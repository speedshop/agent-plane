#[allow(unused_imports)]
pub use ap_runtime::nomad_resources::{
    MHZ_PER_CPU, build_dispatch_payload, dispatch_meta_for_lease, dispatch_meta_for_resources,
};

use crate::{
    engine, lease,
    reservations::{Claim, durable, ending},
};
use anyhow::{Context, Result, ensure};
use rustix::{
    io::{FdFlags, fcntl_setfd},
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
    },
};
use std::{
    fs::{self, File},
    io::{IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{fd::AsFd, unix::net::UnixStream},
    path::Path,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::UnixListener, time};

const SOCKET: &str = "allocation.sock";
const TIMEOUT: Duration = Duration::from_secs(3);

pub fn queue(id: &str, lock: File, signed: String, exp: u64) -> Result<()> {
    let job = Path::new("jobs").join(id);
    let path = job.join(SOCKET);
    let listener = UnixListener::bind(&path)?;
    tokio::spawn(async move {
        let result = async {
            loop {
                if lease::now()? >= exp || ending(&job)? || job.join("suspend").try_exists()? {
                    return Ok(());
                }
                let Ok(incoming) =
                    time::timeout(Duration::from_millis(250), listener.accept()).await
                else {
                    continue;
                };
                let (mut stream, _) = incoming?;
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                let mut control = SendAncillaryBuffer::new(&mut space);
                let fds = [lock.as_fd()];
                ensure!(
                    control.push(SendAncillaryMessage::ScmRights(&fds)),
                    "cannot transfer reservation"
                );
                ensure!(
                    sendmsg(
                        &stream,
                        &[IoSlice::new(b"L")],
                        &mut control,
                        SendFlags::empty()
                    )? == 1,
                    "reservation transfer failed"
                );
                time::timeout(TIMEOUT, stream.write_all(signed.as_bytes())).await??;
                return Ok::<_, anyhow::Error>(());
            }
        }
        .await;
        if let Err(error) = result {
            eprintln!("allocation handoff {}: {error}", job.display());
        }
        if let Err(error) = fs::remove_file(&path) {
            eprintln!("removing {}: {error}", path.display());
        }
    });
    Ok(())
}

pub fn receive(id: &str, allocation: &str) -> Result<(File, String)> {
    ensure!(
        lease::valid_id(id) && engine::valid_uuid(allocation),
        "invalid Nomad placement"
    );
    let job = Path::new("jobs").join(id);
    let claim = Claim::read(&job)?;
    ensure!(claim.nomad, "not a Nomad reservation");
    let stream = UnixStream::connect(job.join(SOCKET))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    let msg = recvmsg(
        &stream,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::empty(),
    )?;
    ensure!(msg.bytes == 1 && byte == *b"L", "missing reservation");
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next() else {
        anyhow::bail!("missing reservation lock");
    };
    let lock = File::from(fds.next().context("missing reservation lock")?);
    fcntl_setfd(&lock, FdFlags::CLOEXEC)?;
    let mut signed = String::new();
    stream
        .take((crate::MAX_LEASE_BODY_BYTES + 1) as u64)
        .read_to_string(&mut signed)?;
    ensure!(
        claim.matches(&signed) && claim.boot == engine::boot_id()?,
        "invalid placement handoff"
    );
    let _gate = engine::try_gate(&job)?.context("placement finalizing")?;
    ensure!(
        !ending(&job)? && lease::now()? < claim.exp && !job.join("suspend").try_exists()?,
        "placement no longer active"
    );
    let mut record = File::create_new(job.join("allocation"))?;
    record.write_all(allocation.as_bytes())?;
    durable(&record)?;
    durable(&File::open(&job)?)?;
    Ok((lock, signed))
}
