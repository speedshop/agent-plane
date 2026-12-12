# Security

The threat model for agent-plane as the [spec](spec/README.md) describes it. It says what agent-plane protects, from whom, which components are trusted, and what it promises. An implementation records separately which promises it keeps and the risks it accepts on the way.

## Assumptions

- **Every agent is hostile.** Any session may be prompt-injected or misaligned at any moment, and keeps trying after it is refused. Instructions to an agent are defense in depth, never a control.
- **All code in a sandbox is hostile.** Repositories, dependencies, installers and tools that run in a sandbox can be malicious, and can act with everything the sandbox holds.
- **A harness is trusted code running hostile instructions.** The harness program is a supported release, vetted like any other dependency of the plane. What the agent writes reaches the world only as the harness's tool calls, so the harness's grants bound it.
- **One tenant.** One organization runs agent-plane. Its operators, the people who start sessions and decide access requests, may be several, and none is defended against.

## Terms

- **Compartment:** a set of projects whose confidential information and grants are kept apart from every other compartment. A business might give each customer a compartment; a team might give each service one, so that compromising one service's sessions does not expose another's code.
- **Confidential information:** source code, data and transcripts that belong to one compartment.

## Assets

In order of value:

1. Credentials, for upstream services and for agent-plane's own components.
2. The ability to act on upstream systems: pushing, merging, deploying, deleting, and anything else a grant permits.
3. Inference subscriptions and provider accounts.
4. Confidential information.
5. Clients: operators' devices and accounts, including on message services.
6. Harness hosts, compute surfaces and backups.

## Trust

The access broker is the one trusted component. It holds every credential, issues and closes identities, keeps and enforces grants, and asks an operator to decide access requests. Compromising it is a total loss, so it is small, does only that, and runs in its own isolated container or host apart from any harness or sandbox — never sharing a sandbox VM, credentials directory, or host socket with them. Single-machine deployments may run the access broker and hosted harnesses in separate unprivileged containers on the same host (while keeping untrusted sandbox code behind a VM boundary); larger deployments may additionally place them on separate hosts or VMs.

Deciding an access request also trusts:

- **The operator's hardware authenticator,** such as a security key or a phone's secure element, which signs only when a person present touches it. Who can enroll an authenticator is broker administration.
- **Whatever shows the operator the request** at the moment they approve, because the operator signs what they are shown. Whatever asks the operator, such as a separate approval service, is part of the access broker and trusted the same way.

Notification services only say that a request is waiting. They are trusted with nothing but its metadata.

The dispatcher is trusted with the grants it can attach without a person: everything within the ceiling an operator sets for it in the access broker. Every other component is assumed compromisable, and each promise below bounds what its compromise can do: the provisioner, the MCP and model gateways, harness hosts, sandboxes and the compute surfaces that run them.

A harness is trusted to carry out the agent's requests only as tool calls, and to keep its identity out of the sandbox. A harness that does not, through a malicious release or a bug, can do whatever its session's grants allow, and no more. A harness client's machine is trusted the same way as the client itself.

A client, whether an operator's device or their account on a message service such as Slack, acts with its operator's full authority, up to the dispatcher's ceiling, until its sign-in expires or is revoked. agent-plane sets no rules for clients, so the tenant must secure every device and message account its operators use as one.

## Threats

- **A prompt-injected or misaligned session.** Untrusted text in repositories, issues, pull request comments, web pages, tool results or package documentation steers an agent. This is the primary threat.
- **Malicious code in a sandbox.** A compromised dependency, installer or tool runs inside a sandbox, or the agent runs one there.
- **A sandbox attacking its harness.** Command output, file contents or a crafted error from the sandbox tries to make the harness act as something else, leak its identity, or run code on the harness host.
- **A compromised harness.** A malicious harness release, or a harness host taken over.
- **A careless agent.** An agent does something destructive without being attacked.
- **A compromised untrusted component.** The dispatcher, a gateway, the provisioner or a compute surface is taken over through a vulnerability or a malicious release.
- **An agent working on its approvals.** A session tries to answer, forge, replay or widen its own approval, to change which actions need one, or to wear an operator down with requests.
- **A compromised client.** A lost or stolen device, a taken-over message account, or a compromised machine running a harness client.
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

4. Each session has its own identity, held by its harness, and each sandbox has its own identity. A session's identity and its initial sandbox's identity are opened at launch with the template's grants and sandbox grants; each additional or standalone sandbox gets its own identity with the template's sandbox grants or a narrower subset. A sandbox's identity is closed when that sandbox suspends, ends, fails to start, or its parent session suspends or ends, and a session's identity is closed when the session suspends, ends, or fails to launch. An identity is also closed when its holder is replaced; waking a suspended session opens fresh identities. A closed identity is refused within one minute. A session has no maximum lifetime, so neither do its identities.
5. A session and each sandbox reach only what their grants name, as narrowly as each service allows: one repository, one channel, one inference provider, one tool.
6. The dispatcher can attach grants only within its ceiling, which excludes static credentials, services' grants and broker administration. A compromised dispatcher can use access through its sessions and sandboxes but cannot take a credential or create access beyond that ceiling.
7. A session's grants, and each sandbox's grants, reach only their own compartment.
8. A sandbox never holds a session's identity. A sandbox's identity reaches neither gateway, cannot call the dispatcher, and cannot file an access request, so code in a sandbox reaches upstream only through its sandbox grants.
9. A session that schedules a follow-up session, or asks another session for something over the intercom, passes no useful privileges or credentials: the other session acts only with its own grants, never ones inherited from the caller.

### Approvals

10. Most access is granted by the dispatcher at launch, narrowly, within its ceiling, with no person involved. An action that is destructive or hard to reverse is never within the ceiling: merging, deploying, publishing, deleting, writing to production, changing an account, and anything needing administrator rights. Requesting an additional or replacement sandbox beyond a session's template bounds—more resources, another runtime or feature, or a compute surface the template does not allow (such as an `elastic` surface)—also stays outside the ceiling. A session reaches any of these only through an access request an operator approves. The ceiling does not reach a stand-in's traffic, which the access broker does not check: the operator's choice of credential is its only limit. An operator who wants a narrower limit chooses a narrower credential or offers the service through an MCP server instead.
11. An operator approves an access request with an assertion from a hardware authenticator the tenant enrolls for them, which the access broker binds to that one request. Tapping a notification approves nothing.
12. The approval shows what the action does: the session, the project, the compartment, the capability and the exact action with its arguments (including, for an escalated sandbox request, the requested resources, compute surface or tier, and lifetime). It never shows the agent's explanation as fact.
13. An approval grants that one action, or a short-lived grant within the session's compartment, and nothing else. It cannot be replayed for another request.
14. An action needs approval when no grant covers it. Only an operator changes grants, the dispatcher's ceiling and enrolled authenticators, directly in the access broker and with the same assertion as an approval. No session, gateway, dispatcher or template can widen a grant, raise the ceiling or decide an access request.
15. A gateway may hold a call while its session's access request is decided, but it decides nothing. If a compromised gateway forwards the call anyway, the access broker refuses it, because no grant covers it.
16. Repeated requests are rate-limited per session, so a session cannot wear an operator down. An unanswered request expires and counts as refused.

### Confidential information

17. A session's inference grants reach a model only through the model gateway, under a grant that names the inference provider.
18. A session's inference grants name only the inference providers that serve its template's model set, so an operator decides which providers see a compartment's confidential information by choosing the templates and model sets allowed in it. An inference provider sees everything its sessions send it.
19. Storage that holds confidential information is encrypted at rest, and transcripts are copied only to such storage.
20. agent-plane's own channels between sessions, the intercom and follow-up sessions, stay within one compartment.

### Isolation

21. A sandbox cannot read or change another session's filesystem, cannot launch, inspect or steer another sandbox or any harness, and cannot reach a harness host or the compute surface's own files or credentials. A snapshot is saved only after its build sandbox's identity is closed, starts sandboxes only in its own project, and is as hostile as the code that built it. A suspended sandbox's saved disk holds no live identity, is as hostile as a running sandbox, and is never mounted outside its own session.
22. Untrusted code runs only in sandboxes. The plane's harness hosts, the access broker and the host that runs it never run a repository's code, a command the agent chooses, or an unvetted dependency. A harness treats everything the sandbox returns as data.

### Network

23. Every service that controls agent-plane, including the dispatcher, the gateways, the access broker and the provisioner, is reachable only from clients, through their sign-in, and the components that need it, and each requires authentication.
24. A sandbox may reach the public internet and its local network directly, without the access broker, but carries no credential when it does, other than a dynamic secret its sandbox grants disclose. A stand-in carries nothing outside the access broker. A harness host the plane runs reaches only the dispatcher, the gateways, the access broker and its sandbox endpoints. A client reaches a hosted harness only through the dispatcher's tunnel, and only the pane of a session its operator may attach to.

### Audit and recovery

25. Every brokered request, refusal, access request and approval is logged with the session that made it. No session, gateway or dispatcher can change or delete that log.
26. Transcripts and the state of the access broker and the dispatcher are backed up to storage that no session or untrusted component can delete or overwrite, and restores are tested.
27. Every machine agent-plane runs on, including each harness host and compute surface, can be rebuilt from a blank disk.

### Clients

28. Each client signs in as one operator.
29. Revoking an operator, a device or a message account's link closes every session and sandbox identity it started within one minute. The dispatcher also ends those sessions and sandboxes, but only the loss of access is guaranteed, because a compromised provisioner or compute surface can keep a sandbox or hosted harness running.

## Out of scope

- Nation-state attackers.
- Compromise of an inference provider, a message service, the operators' device and operating system vendors, or the private network provider.
- Physical intrusion into where agent-plane runs.
- Malicious operators.

## Accepted risks

- **Sessions talking to each other.** agent-plane does not stop two sessions, even in different compartments, from passing information through any service or network path both can reach, such as a shared issue tracker, a public message board or the same MCP tool. Only a template that turns off the intercom, network access and the MCP gateway closes these paths.
- **Sandbox runtime escape.** Code that escapes its sandbox runs on the compute surface. Promises 1, 14 and 24 still hold, because the compute surface holds no credentials and cannot change grants, but it may reach other sandboxes and hosted harnesses on the same surface. A harness never shares a VM with a sandbox, so an escape must break out of the sandbox's VM to reach it.
- **The dispatcher's ceiling.** A compromised dispatcher, or a compromised client, can steer any session and use everything within the dispatcher's ceiling across every compartment.
- **An operator approving the wrong thing.** Promises 11 to 13 make each approval specific and deliberate; they cannot make it wise. A compromised device showing the request can show something other than what is signed.
- **What upstream services see.** Inference providers retain what their terms allow, and services agent-plane calls see the requests it makes.
- **Data a session may read.** A session can send what its grants let it read to anywhere its network allows, by writing it into the sandbox.
- **A harness client's machine.** A client-run session's harness runs on its operator's machine, so that machine's compromise is the session's compromise, bounded by the session's grants.
- **Loss of the access broker.** Its compromise is a total loss.
