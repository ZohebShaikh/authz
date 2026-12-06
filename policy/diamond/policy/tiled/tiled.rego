# Access to the tiled tree, which is laid out as:
#
#   path                              tag          written by
#   i22                               i22          service account, beamline and super admins
#   i22/public/...                    public       beamline and super admins
#   i22/cm12345-1                     12345-1      service account
#   i22/cm12345-1/raw/<scan>          12345-1      service account
#   i22/cm12345-1/processed/<uuid>    12345-1,p    users on the visit
#
# "service account" is the tiled-writer account blueapi uses on that beamline.
# It makes the visit and raw folders; the processed folder is made by the first
# workflow to need it, as a user on the visit.
#
# Tags only decide what a caller sees: tiled keeps the nodes carrying a tag in
# `user_sessions`. Who may write is decided on `input.path`, the node's keys
# from the root, because a tag doesn't say enough: i22/public and b07/public
# are both tagged "public". Visit tags have no proposal code ("cm") since
# data.diamond.data only has the proposal number.
package diamond.policy.tiled

import data.diamond.policy.admin
import data.diamond.policy.beamline as beamline_policy
import data.diamond.policy.session
import data.diamond.policy.token
import rego.v1

read_scopes := {"read:metadata", "read:data"}

write_scopes := {"write:metadata", "write:data", "create:node", "register"}

# METADATA
# title: Tiled Scopes
# description: |
#   What the caller may do to the node at `input.path`. Creating a node needs
#   these on its parent, as well as Node Access Tags for the node itself.
#   Reading is always in scope, since User Tags already hides what the caller
#   may not see.
#   Requires:
#     - `input.token`, a JWT
#     - `input.path`, the node's keys from the root; read only without it
# entrypoint: true
default scopes := {"read:metadata", "read:data"}

scopes := read_scopes | write_scopes if _writable

# Tiled wants both of these on a folder to add to it. Node Access Tags only lets
# these users add processed, and Modify Node Access Tags keeps them from changing
# the visit folder itself.
scopes := read_scopes | {"write:metadata", "create:node"} if {
	count(input.path) == 2
	_on_visit
}

# METADATA
# title: Node Access Tags
# description: |
#   The access tags to stamp on the node the caller is creating at
#   `input.path`, or undefined if they may not create it.
#   Requires:
#     - `input.token`, a JWT
#     - `input.path`, the new node's keys from the root
# entrypoint: true
user_session := _node_tags if _writable

# METADATA
# title: Modify Node Access Tags
# description: |
#   The access tags the existing node at `input.path` must carry, or undefined
#   if the caller may not change it or its metadata. Tags follow from the path, so a caller
#   can't choose them, for example to make their processed data public.
#   Requires:
#     - `input.token`, a JWT
#     - `input.path`, the node's keys from the root
# entrypoint: true
modify_session := _node_tags if _writable

# METADATA
# title: User Tags
# description: |
#   The tags the caller may see among the children of a node on the beamline
#   `input.path[0]`, or of the root if the path is empty. "*" is every tag:
#   for super admins, and for beamline admins and service accounts inside
#   their own beamline, so they need no tag per visit.
#   Everyone may see "public" and the beamline folders that lead to it.
#   Requires:
#     - `input.token`, a JWT
#     - `input.path`, only its first key is used
# entrypoint: true
user_sessions contains "*" if _sees_everything

user_sessions contains "public" if {
	token.claims
	not _sees_everything
}

user_sessions contains beamline if {
	token.claims
	not _sees_everything
	some beamline, _ in data.diamond.data.beamlines
}

user_sessions contains tag if {
	not _sees_everything
	some id in _subject_sessions
	s := data.diamond.data.sessions[format_int(id, 10)]
	visit := visit_tag(s.proposal_number, s.visit_number)
	some tag in [visit, processed_tag(visit)]
}

visit_tag(proposal, visit) := $"{proposal}-{visit}"

processed_tag(visit) := $"{visit},p"

default _sees_everything := false

_sees_everything if admin.is_admin(token.claims.fedid)

_sees_everything if input.path[0] in beamline_policy.user_beamlines

_subject_sessions contains id if some id in session.subject.sessions

_subject_sessions contains id if {
	some proposal in session.subject.proposals
	some id in data.diamond.data.proposals[format_int(proposal, 10)].sessions
}

# The [proposal number, visit number] of the visit input.path is in. Undefined
# unless the visit exists and is on the path's beamline.
_visit := [proposal, visit] if {
	[[_, p, v]] := regex.find_all_string_submatch_n(`^[a-z]{2}([1-9]\d*)-(\d+)$`, input.path[1], -1)
	proposal := to_number(p)
	visit := to_number(v)
	session.beamline_for(proposal, visit) == input.path[0]
}

_node_tags := [input.path[0]] if {
	count(input.path) == 1
	data.diamond.data.beamlines[input.path[0]]
}

_node_tags := ["public"] if input.path[1] == "public"

_node_tags := [visit_tag(_visit[0], _visit[1])] if count(input.path) == 2

_node_tags := [visit_tag(_visit[0], _visit[1])] if input.path[2] == "raw"

_node_tags := [processed_tag(visit_tag(_visit[0], _visit[1]))] if input.path[2] == "processed"

# A token that also names a user is judged as that user, never as the account.
_is_tiled_writer if {
	"tiled-writer" in token.claims.aud
	not token.claims.fedid
}

_is_beamline_writer if {
	_is_tiled_writer
	input.path[0] == token.claims.beamline
}

_is_beamline_admin if admin.is_admin(token.claims.fedid)

_is_beamline_admin if input.path[0] in admin.beamline_admin_for_subject[token.claims.fedid]

# The root: only to create beamline folders in.
_writable if {
	input.path == []
	_is_tiled_writer
}

_writable if {
	input.path == []
	admin.is_admin(token.claims.fedid)
}

_writable if {
	count(input.path) == 1
	_node_tags
	_is_beamline_writer
}

_writable if {
	count(input.path) == 1
	_node_tags
	_is_beamline_admin
}

_writable if {
	input.path[1] == "public"
	data.diamond.data.beamlines[input.path[0]]
	_is_beamline_admin
}

_writable if {
	count(input.path) == 2
	_visit
	_is_beamline_writer
}

_writable if {
	input.path[2] == "raw"
	_visit
	_is_beamline_writer
}

_writable if {
	input.path[2] == "processed"
	_on_visit
}

_on_visit if session.access_session(token.claims.fedid, _visit[0], _visit[1])
