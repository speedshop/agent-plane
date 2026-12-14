---
status: accepted
---

# Start hosted harnesses in Docker and place sandboxes on demand

Waiting for a sandbox and then cold-booting a second microVM for the harness puts both starts before inference. Restore [v3's lazy sandbox placement](https://github.com/speedshop/sfactory-v3/blob/e27d1c7/apps/provisioner/app/services/placement_coordinator.rb#L18-L25) and Docker harnesses. Keep [the control services](0001-agent-plane-appliance.md#runtime-boundaries) in independent microVMs.

- Start the harness from a prepared Docker image. Give it isolated session state and only its authorized endpoints. Never mount the repository, Docker socket or infrastructure credentials. The appliance owns local setup; do not require the operator to install Docker Desktop.
- A session authorized for workspace tools can start inference before it has a sandbox. The first such tool waits for placement. A session without workspace authority gets no workspace tools. Neither can execute repository code on the harness host.
- Branch a new smolvm sandbox from the newest eligible project snapshot, or the prepared runtime base if none exists. Refresh the checkout and run the applicable hooks inside the branch. Wake a suspended workspace on its own disk, never on a new branch.

This changes the implementation, not the authority model. The broker still checks scope and capacity separately for each placement. Prove the [first tool and its result](https://github.com/speedshop/agent-plane-home/blob/main/validation/nomad-t3-cutover.md#ten-seconds-to-first-tool-activity) separately: a fast tool notification can hide a long wait for a sandbox.
