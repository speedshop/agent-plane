# Glossary

**Access broker**

The one service that holds credentials, issues identities, and keeps grants and access requests.

**Access request**

An identity's request for a grant it does not hold, including a single use of one action. A person decides it in the access broker's operator interface. Every approval in agent-plane is an access request.

**Attach handle**

What the dispatcher gives a terminal client to attach to one hosted harness's pane through the dispatcher's tunnel. It reaches that pane and nothing else on the harness host.

**Capability**

A service or resource an identity can use through a grant, such as a GitHub repository, an inference provider or sandbox compute.

**Channel adapter**

The dispatcher's per-client mapping between a message client's threads and sessions.

**Client**

Anything that starts, watches, or steers sessions through the dispatcher, signed in as one operator. Terminal, message, GUI, and API clients. Anything that starts sessions on a schedule or an event, such as a Fabro workflow, is an API client.

**Compartment**

A set of projects whose confidential information and grants are kept apart from every other compartment. The access broker attaches a session only grants from its project's compartment.

**Compute surface**

A source of compute for sandboxes and hosted harnesses: a single host, a cluster scheduler (such as Nomad or Kubernetes) that may also run other workloads, or an elastic cloud provider (such as Modal or Fly). Each compute surface supports one or more sandbox runtimes and advertises its tier (`owned` or `elastic`).

**Connection**

A named link to an upstream account or installation managed by the access broker (for example `acme-github`, `acme-sentry`, or `acme-linear`), scoped to a compartment and backed by whatever authentication that service uses—OAuth, a GitHub App installation, or a static API token. Templates reference connections by name without knowing how they authenticate.

**Credential**

An upstream secret, such as an API key, token, SSH key, or database password. Only the access broker holds credentials.

**Dispatcher**

The one component clients can reach, and the source of truth about sessions.

**Grant**

Permission for one identity to use one capability within a scope, possibly until it expires.

**Grant policy**

The part of a template that classifies each tool or capability as `granted` at launch, `requestable` through an access request, or `forbidden` (omitted).

**Harness**

The session's head: the trusted agent loop that talks to the model and calls tools, running outside the sandbox. Pi, Claude Code, or Codex.

**Harness adapter**

Our per-harness interface to a harness. It points the harness's tools at the gateways (binding the session's default sandbox through the unified sandbox capability API), and turns every harness into the one structured protocol that the dispatcher and GUI clients use.

**Harness host**

A machine the plane provisions to run hosted harnesses. It runs no command the agent chooses.

**Hosted session**

A session whose harness runs on a harness host the plane provisions.

**Identity**

Who is asking: one session, one sandbox, or one service. Issued by the access broker, it proves who is asking and permits nothing by itself. A session and each sandbox hold one identity at a time; a sandbox's identity loses access within one minute of that sandbox ending (or its session ending), and a session's last identity loses access within one minute of the session ending.

**Inference policy**

A named condition on which model routes a launch may use. For example, `usa-no-train` restricts the choice of route; `unrestricted` adds no data-handling requirement.

**Inference provider**

A service that serves a model. Anthropic, OpenAI, or Google.

**Intercom**

A communication bus between sessions in the same project.

**Invocation**

One user message or other non-agent turn within a session, ending when the harness returns a result, fails, or is cancelled. A session can have many invocations.

**Launch**

A project, a template, any overrides and either a prompt to start a session or a command to start in a sandbox without a session. A client may name only a repository and a prompt; the dispatcher finds or creates the project and uses its default template.

**Lease**

A time-limited reservation against a grant for one use of a capability. It counts against available capacity until released or expired.

**MCP gateway**

The one MCP endpoint through which a session reaches its tools.

**Model**

The language model a session uses: its template's default model, or another from the template's model set that the launch picks.

**Model gateway**

The one service every model request passes through on its way to an inference provider.

**Model route**

How a session reaches its inference provider, and whether it bills an API key or a subscription.

**Model set**

The candidate models for a launch using a template, chosen from the models the model gateway serves: named models, all of them, or those of a model route, an inference provider or a tag. It includes the template's default model.

**Operator**

A person who starts sessions through clients and decides access requests. One tenant may have several.

**Project**

A unit of work—usually one repository—that sessions belong to. Every project belongs to one compartment and carries its own repositories, inference policy, default template, setup, services, and resume configuration, and the template its snapshots are built with; projects are managed by the dispatcher. A project is declared in the template catalog or created from a project rule.

**Project rule**

A mapping from repositories, by owner and optionally by visibility, to a compartment, an inference policy and a default template. The dispatcher creates a project from the first rule that matches a launch's repository, and refuses a repository that no rule matches.

**Provisioner**

The provider of sandbox compute and hosted harness placement. It manages these resources independently on compute surfaces.

**Sandbox**

An isolated runtime holding a workspace, where untrusted commands execute. Everything in it is hostile. Belongs to a project and optionally a session.
_Avoid_: worker, container, VM

**Sandbox endpoint**

The authenticated transport interface backing the unified sandbox capability API for a running sandbox: run a command, read a file, write a file. Only its session's identity (or a broker-authorized sandbox capability token) can call it.

**Sandbox grant**

A grant a template marks for the sandbox's identity rather than the session's: the git remote, an upstream API that tools in the sandbox call themselves through a stand-in, or a dynamic secret that tools in the sandbox use directly.

**Sandbox runtime**

A kind of OS environment for sandboxes: the host directly, a VM, or a microVM, with different levels of isolation and lifecycle capabilities.

**Scope**

The limits on use of a capability, such as actions, resources and concurrent quantities. Each capability defines which limits it can enforce.

**Session**

One harness conversation with a transcript. It outlives any sandbox and any client connection, and a hosted session outlives its harness. Belongs to a project, lasts through many invocations, and may be suspended when idle (freeing compute while keeping its sandbox disk) and later archived (freeing disk while keeping its transcript) according to configurable thresholds, or ended explicitly.

**Snapshot**

The saved disk of a sandbox after a project's setup script ran on the default branches of its repositories. New sandboxes in that project start from its newest snapshot. Saved only after its build sandbox's identity is closed, so nothing on its disk still grants access.
_Avoid_: image, base image, golden image

**Stand-in**

A worthless value the access broker gives a sandbox in place of a brokered credential, in an environment variable its grant names, so ordinary tools such as `git` and `gh` work unchanged. The broker swaps it for the real credential on every request to that capability that passes through it; the credential's own scope is the limit.
_Avoid_: fake token, placeholder token

**State hook**

A per-harness hook that reports invocation state to the dispatcher.

**Template**

Reusable configuration for a session or a standalone sandbox. A template may apply across projects—scoping its grants and workspace to the launch's project—or be pinned to specific projects or compartments.

**Template catalog**

The stand-alone Git repository holding every template, checked by plane-wide rules.

**Toolkit**

A named set of MCP gateway connections, deciding which tools a session sees. It permits nothing; grants do. Templates reference toolkits by slug.

**Transcript**

The durable record of a session. Stored apart from the harness host and the sandbox.

**Workspace**

The filesystem in a sandbox where the session's repositories and files live.
