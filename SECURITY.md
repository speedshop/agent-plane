# Security

The threat model for agent-plane as the [spec](spec/) describes it. It says what agent-plane protects, from whom, which components are trusted, and what it promises. An implementation records separately which promises it keeps and the risks it accepts on the way.

## Assumptions

- **Every agent is hostile.** Any session may be prompt-injected or misaligned at any moment, and keeps trying after it is refused. Instructions to an agent are defense in depth, never a control.
- **All code in a sandbox is hostile.** Repositories, dependencies, installers and tools that run in a sandbox can be malicious, and can act with everything the sandbox holds.
- **A harness is trusted code running hostile instructions.** The harness program is a supported release, vetted like any other dependency of the plane. What the agent writes reaches the world only as the harness's tool calls, so the harness's grants bound it.
- **One tenant.** One organization runs agent-plane. Its operators, the people who start sessions and decide access requests, may be several, and none is defended against. All operators share visibility across sessions and previews and hold equal launch and approval authority; multi-operator identities exist for audit attribution, collaboration, and device or operator revocation.

## Terms

- **Compartment:** a set of projects whose confidential information and grants are kept apart from every other compartment. A business might give each customer a compartment; a team might give each service one, so that compromising one service's sessions does not expose another's code.
- **Confidential information:** source code, data and transcripts that belong to one compartment.

## Assets

In order of value:

1. Credentials, for upstream services and for agent-plane's own components.
2. The ability to act on upstream systems: pushing, merging, deploying, deleting, and anything else a grant permits.
3. Inference subscriptions and provider accounts.
4. Confidential information.
5. Clients: operators' devices and accounts.
6. Harness hosts, compute surfaces and backups.

## Trust

The access broker is the one trusted component. It holds every credential, issues and closes identities, keeps and enforces grants, and asks an operator to decide access requests. Compromising it is a total loss, so it is small, does only that, and runs in its own isolated container or host apart from any harness or sandbox — never sharing a sandbox VM, credentials directory, or host socket with them. On a single-machine, single-user laptop installation (`ap init` / `ap daemon`), the access broker and hosted harnesses may run as separate local processes under the operator's account (while keeping untrusted sandbox code behind a VM boundary), which is an accepted risk below; cluster and multi-operator deployments place the access broker in its own isolated container, VM, or host apart from any harness or sandbox.

Deciding an access request also trusts:

- **The operator's hardware authenticator,** such as a security key or a phone's secure element, which signs only when a person present touches it. Who can enroll an authenticator is broker administration.
- **Whatever shows the operator the request** at the moment they approve, because the operator signs what they are shown. Whatever asks the operator, such as a separate approval service, is part of the access broker and trusted the same way.

Notification services only say that a request is waiting. They are trusted with nothing but its metadata.

The broker verifies launch authority and policy independently of the dispatcher. Catalog reviewers are trusted to choose policy within operator-set compartment ceilings, not to change those ceilings. The following components are assumed compromisable: the dispatcher, the provisioner, the MCP, model and preview gateways, harness hosts, sandboxes and the compute surfaces that run them. Out-of-process compute surface plugins run inside the untrusted provisioner boundary; they never access the access broker's store and receive only per-operation credentials sealed to that operation.

A harness is trusted to carry out the agent's requests only as tool calls, and to keep its identity out of the sandbox. A harness that does not, through a malicious release or a bug, can do whatever its session's grants allow, and no more.

A client acts with its operator's full authority until its sign-in expires or is revoked. agent-plane sets no rules for clients, so the tenant must secure every device and client account its operators use as one.

## Threats

- **A prompt-injected or misaligned session.** Untrusted text in repositories, issues, pull request comments, web pages, tool results or package documentation steers an agent. This is the primary threat.
- **Malicious code in a sandbox.** A compromised dependency, installer or tool runs inside a sandbox, or the agent runs one there.
- **A sandbox attacking its harness.** Command output, file contents or a crafted error from the sandbox tries to make the harness act as something else, leak its identity, or run code on the harness host.
- **A compromised harness.** A malicious harness release, or a harness host taken over.
- **A careless agent.** An agent does something destructive without being attacked.
- **A compromised untrusted component.** The dispatcher, a gateway, the provisioner or a compute surface is taken over through a vulnerability or a malicious release.
- **An agent working on its approvals.** A session tries to answer, forge, replay or widen its own approval, to change which actions need one, or to wear an operator down with requests.
- **A compromised client.** A lost or stolen device, or a taken-over client account.
- **Cross-compartment reach.** A session in one compartment tries to use another compartment's grants or read its confidential information.
- **A compromised neighbor.** Another machine that can reach agent-plane's components over the network, such as a device on the same LAN or tailnet.
- **Upstream services.** Inference providers and the services agent-plane calls see what is sent to them.

## Promises

Each promise holds even when every untrusted component is compromised, unless it says otherwise.

### Credentials

1. Credentials live only in the access broker, apart from the dynamic secrets in promise 3. None is stored in a template, the template catalog, a repository, a sandbox, a harness host, a harness's context, a gateway, the dispatcher or the provisioner.
2. A harness's only secret is its session's identity. A sandbox's only secrets are its own identity and any dynamic secrets its sandbox grants disclose. A stand-in is not a credential: it is bound to the sandbox's identity, works only through the access broker, and ends with that identity. An identity permits nothing beyond its grants.
3. A brokered credential is injected into the upstream request and never returned to the caller. Only an operator, working directly in the access broker, discloses a static credential; a session or sandbox may receive only a dynamic secret its grant names, which ends with the grant. A dynamic secret is an escape hatch for services the broker cannot inject into: the sandbox uses it directly, without the access broker.

### Grants and sessions

4. Each session has its own identity, held by its harness, and each sandbox has its own identity, parented to its session's identity when spawned by a session. A session starts with its own grants. Each sandbox gets only the template's sandbox grants or a narrower subset. A session without a sandbox has no sandbox identity. A sandbox's identity is closed when that sandbox suspends, ends, fails to start, or its parent session suspends or ends, and closing or revoking a session's identity automatically invalidates every child sandbox identity it spawned. An identity is also closed when its holder is replaced; waking a suspended session opens fresh identities. A closed identity is refused within one minute. A session has no maximum lifetime, so neither do its identities.
5. A session and each sandbox reach only what their grants name, as narrowly as each service allows: one repository, one channel, one inference provider, one tool.
6. The broker binds each launch to an independently authorized project, compartment and policy revision. A compromised dispatcher cannot substitute a policy, mint grants or replay a launch. Concurrent leases cannot exceed authorized capacity, even across identity changes.
7. A session's grants, and each sandbox's grants, reach only their own compartment.
8. A sandbox never holds a session's identity. A sandbox's identity reaches neither gateway, cannot call the dispatcher, and cannot file an access request, so code in a sandbox reaches upstream only through its sandbox grants.

### Approvals

9. The broker grants only the pinned policy's given scope at launch, within the compartment's automatic ceiling. An action that is destructive or hard to reverse is never within the ceiling: merging, deploying, publishing, deleting, writing to production, changing an account, and anything needing administrator rights. A session reaches one only if requestable and approved. The ceiling does not reach a stand-in's traffic, which the access broker does not check: the operator's choice of credential is its only limit. An operator who wants a narrower limit chooses a narrower credential or offers the service through an MCP server instead.
10. An operator approves an access request with an assertion from a hardware authenticator the tenant enrolls for them, which the access broker binds to that one request. Tapping a notification approves nothing.
11. The approval shows what the action does: the session, the project, the compartment, the capability and the exact action with its arguments. It never shows the agent's explanation as fact.
12. An approval grants that one action, or a short-lived grant within the session's compartment, and nothing else. It cannot be replayed for another request.
13. When no grant covers an action, the broker accepts an access request only within both the pinned requestable scope and the compartment's requestable ceiling. Otherwise it refuses without prompting. Only an operator can change ceilings or enrolled authenticators, directly in the broker with the same assertion as an approval. No session, gateway, dispatcher or catalog edit can widen a live grant or decide an access request.
14. A gateway may hold a call while its session's access request is decided, but it decides nothing. If a compromised gateway forwards the call anyway, the access broker refuses it, because no grant covers it.
15. Repeated requests are rate-limited per session, so a session cannot wear an operator down. An unanswered request expires and counts as refused.

### Confidential information

16. A session's inference grants reach a model only through the model gateway, under a grant that names the inference provider.
17. A session's inference grants permit only models in its template's model set on routes that accept its effective inference policy. A template cannot waive a project's inference restriction. An inference provider sees everything its sessions send it.
18. Storage that holds confidential information is encrypted at rest, and transcripts are copied only to such storage.

### Isolation

19. A sandbox cannot read or change another session's filesystem, cannot launch, inspect or steer another sandbox or any harness, and cannot reach a harness host or the compute surface's own files or credentials. Artifacts captured from a sandbox before teardown and ephemeral scratch Git snapshots are scoped strictly to the owning session and compartment and treated by the harness as untrusted data without mounting filesystems across sandboxes. A snapshot is saved only after its build sandbox's identity is closed, starts sandboxes only in its own project, and is as hostile as the code that built it. A suspended sandbox's saved disk holds no live identity, is as hostile as a running sandbox, and is never mounted outside its own session.
20. Untrusted code runs only in sandboxes. The plane's harness hosts, the access broker and the host that runs it never run a repository's code, a command the agent chooses, or an unvetted dependency. A harness treats everything the sandbox returns as data.

### Network

21. Every service that controls agent-plane, including the dispatcher, the gateways, the access broker and the provisioner, is reachable only from clients, through their sign-in, and the components that need it, and each requires authentication.
22. By default, a sandbox has no direct outbound network access; only brokered endpoints for its declared sandbox grants are reachable. A template may grant public internet access, a public host allowlist, or explicit private CIDRs under `grants.sandbox.*.network`, carrying no credential when it does other than a dynamic secret its sandbox grants disclose; host loopback and cloud metadata remain blocked unconditionally. A stand-in carries nothing outside the access broker. A harness host the plane runs reaches only the dispatcher, the gateways, the access broker and its sandbox endpoints. A client reaches a hosted harness only through the dispatcher's tunnel, and only the pane of a session its operator may attach to.

### Audit and recovery

23. Every brokered request, refusal, access request and approval is logged with the session that made it. No session, gateway or dispatcher can change or delete that log.
24. Transcripts and the state of the access broker and the dispatcher are backed up to storage that no session or untrusted component can delete or overwrite, and restores are tested.
25. Every machine agent-plane runs on, including each harness host and compute surface, can be rebuilt from a blank disk.

### Clients

26. Each client signs in as one operator.
27. Revoking an operator or a device closes every session and sandbox identity it started within one minute. It also invalidates any active preview tunnels and preview browser sessions that operator or device opened within one minute. The dispatcher also ends those sessions and sandboxes, but only the loss of access is guaranteed, because a compromised provisioner or compute surface can keep a sandbox or hosted harness running.

## Deployment and exposure boundaries

agent-plane separates strictly internal listeners from listeners intended to be reached by clients, operators, or browsers. Exposing an internal listener to an untrusted network is unsupported. Where a service supports broker-issued tokens, broker-mediated token authentication is the primary access boundary (so an operator holding a broker-issued token can reach operator-facing capabilities directly); network policy serves as defense in depth and as the primary boundary for internal resources that do not support token authentication.

| Listener / service | Intended exposure | Never expose to | Operator / edge requirements |
|---|---|---|---|
| `access broker` API, `provisioner`, `runtime`, `model` gateway, `ap daemon` | Strictly internal: private `0600` Unix sockets on a laptop, or VPC / cluster-internal mTLS only on Kubernetes and Nomad | Never `0.0.0.0` on a laptop; never on a client ingress or the public internet | Private `0700` home directory locally; cluster-internal mTLS and firewall / `NetworkPolicy` isolation on clusters |
| `MCP` gateway | Clients and harness hosts only: `0600` Unix socket or loopback on a laptop, or private VPN / tailnet + cluster-internal mTLS on Kubernetes and Nomad | Never `0.0.0.0` on a laptop; never the public internet directly without an authenticating edge | HTTPS on private network + broker-issued session or operator capability token valid only for the MCP gateway |
| `access broker` operator UI & launch-ticket ingress | Operators only: `0600` Unix socket or loopback on a laptop, or private VPN / tailnet on a cluster | Never the public internet; never the same origin or ingress as `dispatcher` or `preview` | Private network + HTTPS; silent operator auth (local socket, Tailscale `WhoIs` / trusted proxy header, or `HttpOnly` cookie) for launch tickets; enrolled WebAuthn hardware authenticator for approvals and broker admin |
| `dispatcher` (session API and pane tunnel) | Clients only: Unix socket or loopback on a laptop, or private VPN / tailnet on a cluster | Never the public internet directly without an authenticating edge | HTTPS + operator sign-in + single-use broker launch ticket or Ed25519-signed launch |
| `preview` gateway | Intentionally browser-facing: loopback on a laptop, or behind an operator-managed HTTPS reverse proxy | Never on the same root domain or origin as the `access broker` operator UI or `dispatcher` | Dedicated wildcard domain (for example `*.preview.example.com`) for origin isolation, built-in Ed25519 challenge-response login (`ap preview login`), and edge TLS termination, rate limiting, and optional edge SSO (such as Cloudflare Access, Tailscale, or SSO reverse proxy) |

On a single machine, nothing in agent-plane binds to `0.0.0.0` by default; all local listeners use `0600` Unix sockets or `127.0.0.1` inside a `0700` appliance directory.

On clusters, agent-plane assumes a private network perimeter (VPC, VPN, or tailnet) and an operator-managed edge proxy for any browser- or internet-facing surface. Public TLS termination, DDoS / rate limiting, and optional edge SSO (such as Cloudflare Access, Tailscale, or nginx) belong at the operator's edge, complementing the preview gateway's built-in Ed25519 challenge-response login (`ap preview login`). Because preview URLs serve untrusted code from sandboxes, they must always live on a separate origin from the `access broker` operator UI and `dispatcher`.

## Out of scope

- Nation-state attackers.
- Compromise of an inference provider, the operators' device and operating system vendors, or the private network provider.
- Physical intrusion into where agent-plane runs.
- Malicious operators.

## Accepted risks

- **Sessions talking to each other.** agent-plane does not stop two sessions, even in different compartments, from passing information through any service or network path both can reach, such as a shared issue tracker, a public message board or the same MCP tool. Only a template that turns off network access and the MCP gateway closes these paths.
- **Sandbox runtime escape.** Code that escapes its sandbox runs on the compute surface. Promises 1, 13 and 22 still hold, because the compute surface holds no credentials and cannot change grants, but it may reach other sandboxes and hosted harnesses on the same surface. A harness never shares a VM with a sandbox, so an escape must break out of the sandbox's VM to reach it.
- **Single-machine, single-user laptop co-location.** On a single-machine installation supervised by `ap daemon` under one local user account without container isolation, a compromised hosted harness runs under the same OS user as the access broker and could reach the broker's local sockets or credentials directory in `$HOME/.agent-plane-appliance`. Untrusted sandbox code still stays behind a VM boundary, so reaching the broker requires compromising a vetted harness release or escaping the sandbox VM. Deployments that require hard OS isolation between the access broker and hosted harnesses must run them in separate containers, VMs, or hosts.
- **Steering and resource use.** A compromised dispatcher can steer existing sessions and exercise their grants. A compromised client can initiate any launch it is allowed. Per-session leases bound broker authorizations, not aggregate spend across sessions or the physical behavior of a compromised provider.
- **An operator approving the wrong thing.** Promises 10 to 12 make each approval specific and deliberate; they cannot make it wise. A compromised device showing the request can show something other than what is signed.
- **What upstream services see.** Inference providers retain what their terms allow, and services agent-plane calls see the requests it makes.
- **Data a session may read.** A session can send what its grants let it read to anywhere its network allows, by writing it into the sandbox.
- **Loss of the access broker.** Its compromise is a total loss.
