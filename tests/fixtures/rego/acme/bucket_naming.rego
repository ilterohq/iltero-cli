package iltero.assertions["ACME.IAC.RESOURCE.AWS.S3.BUCKET_NAMED_FOR_ITS_TEAM"]

# A bucket's name has to start with the team that owns it. The assertion
# language compares a value to a literal or to another path; it has no way to
# say that one value is a prefix of another, so this rule is written by hand.
#
# The answer is a list holding exactly one result object, carrying exactly
# subject, status, reason and observations — the same shape a compiled rule
# answers with.

subject := {"kind": "resource", "key": input.subject.key}

owner := input.resource.after.tags.owner

name := input.resource.after.bucket

result := {
	"subject": subject,
	"status": "unknown",
	"reason": "the bucket does not say which team owns it",
	"observations": {"unknown": {"reason": "path_missing"}},
} if {
	not input.resource.after.tags.owner
}

result := {
	"subject": subject,
	"status": "pass",
	"reason": "the name starts with the owning team",
	"observations": {"owner": owner},
} if {
	input.resource.after.tags.owner
	startswith(name, concat("", [owner, "-"]))
}

result := {
	"subject": subject,
	"status": "fail",
	"reason": "the name does not start with the owning team",
	"observations": {"owner": owner, "bucket": name},
} if {
	input.resource.after.tags.owner
	not startswith(name, concat("", [owner, "-"]))
}

evaluate := [result]
