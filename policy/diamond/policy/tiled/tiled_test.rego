package diamond.policy.tiled_test

import data.diamond.policy.tiled
import rego.v1

read_scopes := {"read:metadata", "read:data"}

all_scopes := read_scopes | {"write:metadata", "write:data", "create:node", "register"}

diamond_data := {
	"subjects": {
		"alice": {"permissions": [], "proposals": [], "sessions": [11]},
		"bob": {"permissions": ["i22_admin"], "proposals": [], "sessions": []},
		"carol": {"permissions": ["super_admin"], "proposals": [], "sessions": []},
		"dave": {"permissions": [], "proposals": [1], "sessions": []},
		"oscar": {"permissions": [], "proposals": [], "sessions": []},
	},
	"sessions": {
		"11": {"beamline": "i22", "proposal_number": 1, "visit_number": 1},
		"12": {"beamline": "i22", "proposal_number": 1, "visit_number": 2},
		"21": {"beamline": "i22", "proposal_number": 2, "visit_number": 1},
		"31": {"beamline": "b07", "proposal_number": 3, "visit_number": 1},
	},
	"proposals": {
		"1": {"sessions": {"1": 11, "2": 12}},
		"2": {"sessions": {"1": 21}},
		"3": {"sessions": {"1": 31}},
	},
	"beamlines": {"i22": {"sessions": [11, 12, 21]}, "b07": {"sessions": [31]}},
	"admin": {"i22_admin": ["i22"]},
}

user(fedid) := {"fedid": fedid, "aud": ["account"]}

callers := {
	"alice": user("alice"), # on visit cm1-1
	"bob": user("bob"), # i22 admin
	"carol": user("carol"), # super admin
	"dave": user("dave"), # on proposal cm1
	"oscar": user("oscar"), # on nothing
	"writer": {"beamline": "i22", "aud": ["tiled-writer", "account"]},
	# has the beamline claim, but isn't a tiled writer
	"other service": {"beamline": "i22", "aud": ["account"]},
	# a user's token is never treated as the service account
	"oscar as writer": {"fedid": "oscar", "beamline": "i22", "aud": ["tiled-writer", "account"]},
}

# The tags of each node, who may write to it, and who may only add to it.
nodes := {
	"i22": {"tags": ["i22"], "writers": {"writer", "bob", "carol"}},
	"i22/public": {"tags": ["public"], "writers": {"bob", "carol"}},
	"i22/public/a/b": {"tags": ["public"], "writers": {"bob", "carol"}},
	"b07/public": {"tags": ["public"], "writers": {"carol"}},
	"i22/cm1-1": {"tags": ["1-1"], "writers": {"writer"}, "adders": {"alice", "bob", "carol", "dave"}},
	"i22/cm1-1/raw": {"tags": ["1-1"], "writers": {"writer"}},
	"i22/cm1-1/raw/scan/primary": {"tags": ["1-1"], "writers": {"writer"}},
	"i22/cm1-1/processed": {"tags": ["1-1,p"], "writers": {"alice", "bob", "carol", "dave"}},
	"i22/cm1-1/processed/a/b": {"tags": ["1-1,p"], "writers": {"alice", "bob", "carol", "dave"}},
	"i22/cm1-2/processed/a": {"tags": ["1-2,p"], "writers": {"bob", "carol", "dave"}},
	"b07/cm3-1/raw": {"tags": ["3-1"], "writers": set()},
	"b07/cm3-1/processed": {"tags": ["3-1,p"], "writers": {"carol"}},
}

# Places outside the layout, which nobody may write to or create.
misplaced := {
	"i99", # no such beamline
	"i99/public",
	"b07/cm1-1", # the visit is on i22
	"b07/cm1-1/processed",
	"i22/cm1", # the proposal level of the old layout
	"i22/cm1/cm1-1",
	"i22/cm9-1/raw", # no such visit
	"i22/1-1/raw",
	"i22/cm01-1/raw",
	"i22/cm1-1/other",
	"i22/cm1-1/scan",
}

test_writers if {
	every path, node in nodes {
		every name, claims in callers {
			scopes := tiled.scopes with input as {"path": split(path, "/")}
				with data.diamond.policy.token.claims as claims
				with data.diamond.data as diamond_data
			scopes == expected_scopes(name, node)
		}
	}
}

expected_scopes(name, node) := all_scopes if name in node.writers

expected_scopes(name, node) := read_scopes | {"write:metadata", "create:node"} if name in node.adders

expected_scopes(name, node) := read_scopes if {
	not name in node.writers
	not name in object.get(node, "adders", set())
}

# Each list below holds the rule's answer, or is empty if it's undefined.

test_modified_tags if {
	every path, node in nodes {
		every name, claims in callers {
			answers := [tags | tags := tiled.modify_session with input as {"path": split(path, "/")}
				with data.diamond.policy.token.claims as claims
				with data.diamond.data as diamond_data]
			answers == [node.tags | name in node.writers]
		}
	}
}

test_created_tags if {
	every path, node in nodes {
		every name, claims in callers {
			answers := [tags | tags := tiled.user_session with input as {"path": split(path, "/")}
				with data.diamond.policy.token.claims as claims
				with data.diamond.data as diamond_data]
			answers == [node.tags | name in node.writers]
		}
	}
}

test_misplaced_nodes_refused if {
	every path in misplaced {
		every claims in callers {
			tiled.scopes == read_scopes with input as {"path": split(path, "/")}
				with data.diamond.policy.token.claims as claims
				with data.diamond.data as diamond_data
			not tiled.user_session with input as {"path": split(path, "/")}
				with data.diamond.policy.token.claims as claims
				with data.diamond.data as diamond_data
			not tiled.modify_session with input as {"path": split(path, "/")}
				with data.diamond.policy.token.claims as claims
				with data.diamond.data as diamond_data
		}
	}
}

test_root_writers if {
	every name, claims in callers {
		scopes := tiled.scopes with input as {"path": []}
			with data.diamond.policy.token.claims as claims
			with data.diamond.data as diamond_data
		scopes == {true: all_scopes, false: read_scopes}[name in {"carol", "writer"}]
	}
}

test_read_only_without_path if {
	every claims in callers {
		tiled.scopes == read_scopes with input as {}
			with data.diamond.policy.token.claims as claims
			with data.diamond.data as diamond_data
	}
}

# The tags each caller sees at the root and inside each beamline.
everyone := {"public", "i22", "b07"}

visit_member := everyone | {"1-1", "1-1,p"}

proposal_member := visit_member | {"1-2", "1-2,p"}

seen := {
	"alice": {"": visit_member, "i22": visit_member, "b07": visit_member},
	"bob": {"": everyone, "i22": {"*"}, "b07": everyone},
	"carol": {"": {"*"}, "i22": {"*"}, "b07": {"*"}},
	"dave": {"": proposal_member, "i22": proposal_member, "b07": proposal_member},
	"oscar": {"": everyone, "i22": everyone, "b07": everyone},
	"oscar as writer": {"": everyone, "i22": everyone, "b07": everyone},
	"writer": {"": everyone, "i22": {"*"}, "b07": everyone},
}

test_seen_tags if {
	every name, places in seen {
		every beamline, tags in places {
			tiled.user_sessions == tags with input as {"path": [beamline | beamline != ""]}
				with data.diamond.policy.token.claims as callers[name]
				with data.diamond.data as diamond_data
		}
	}
}

# token.claims is undefined for a token that fails verification
test_unverified_token_sees_nothing if {
	tiled.user_sessions == set() with input as {"path": ["i22"], "token": "x.y.z", "audience": "account"}
		with data.diamond.policy.token.verified as [false, {}, {}]
		with data.diamond.data as diamond_data
}
