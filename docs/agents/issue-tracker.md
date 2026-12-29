# Issue tracker: Plane

Issues and specs for this repo live as work items in the Plane project **FluentCertificates** (identifier `FC`). The workspace and connection details are in the gitignored `CLAUDE.local.md`. Use the Plane MCP tools (`workitem`, `workitem_comment`, `workitem_relation`, `label`, `state`) for all operations. GitHub Issues on the repo are not used for tracking.

Load the `plane-work-items` skill before creating or updating work items, comments or pages. It holds the rules for raw-HTML bodies.

## Conventions

- **Create an issue**: `workitem create` with the FC project id, a name, `description_html`, a work item type (Bug, Feature, Chore, Spike or Documentation) and an estimate.
- **Read an issue**: `workitem retrieve` by id, or by its `FC-<n>` identifier. Read its comments with `workitem_comment list`.
- **List issues**: `workitem list` with a PQL filter, such as on label or state.
- **Make an issue a child of a parent**: set `parent` to the parent work item's id.
- **Comment on an issue**: `workitem_comment create` with `comment_html`.
- **Apply / remove labels**: `workitem update` with the full new `labels` list.
- **Close**: comment, then move the state to Done (completed) or Cancelled (won't do).

States: Backlog, Todo, In Progress, In Review, Done, Cancelled.

## When a skill says "publish to the issue tracker"

Create a work item in FC.

## When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a single work item with **child** work items as tickets.

- **Map**: an Epic work item (type resolved with `workitem_type resolve`, name `Epic`), holding the Notes / Decisions-so-far / Fog body.
- **Child ticket**: a work item whose `parent` is the map. Its type is the closest Plane type to the ticket's kind (research or grilling: Spike; prototype or task: Feature or Chore).
- **Blocking**: a `blocked_by` relation via `workitem_relation`. A ticket is unblocked when every blocker is Done or Cancelled.
- **Frontier query**: `workitem list` with `childOf("<map identifier>")`. Drop items that are not open, have an open blocker or have an assignee. The first in map order wins.
- **Claim**: assign the work item to the driving dev and move it to In Progress. This is the session's first write.
- **Resolve**: comment with the answer, move the item to Done, then append a context pointer (gist + `FC-<n>`) to the map's Decisions-so-far.
