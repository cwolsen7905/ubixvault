#!/usr/bin/env bash
# Before upgrading to uBixVault 1.9.0: list every ACL policy rule whose meaning
# changes. From 1.9.0 a write to a new entry needs create and a write to an
# existing entry (or an action such as transit/encrypt) needs update, as in
# Vault. Before 1.9.0 either one allowed any write.
#
# Prints each rule that grants create without update, or update without
# create. Such a rule now allows less than before. Add the missing capability
# if the holder relied on it. No output and exit status 0 means nothing changes.
#
# Needs curl and jq, VAULT_ADDR, and VAULT_TOKEN for a token that can list and
# read sys/policies/acl. Set CURL_OPTS (e.g. "--cacert ca.pem") if needed.
set -uo pipefail
: "${VAULT_ADDR:?set VAULT_ADDR}" "${VAULT_TOKEN:?set VAULT_TOKEN}"
api() { curl -sS --fail-with-body ${CURL_OPTS:-} -H "X-Vault-Token: $VAULT_TOKEN" "$@"; }

if ! names=$(api -X LIST "$VAULT_ADDR/v1/sys/policies/acl"); then
  echo "ERROR: cannot list policies: $names" >&2; exit 1
fi
status=0
while IFS= read -r name; do
  [ -n "$name" ] || continue
  if ! doc=$(api "$VAULT_ADDR/v1/sys/policies/acl/$name"); then
    echo "ERROR: cannot read policy $name: $doc" >&2; status=1; continue
  fi
  hits=$(jq -r --arg n "$name" '
    .data.policy | fromjson | (.path // {}) | to_entries[]
    | (.value.capabilities // []) as $c
    | select(($c | index("deny")) == null)
    | select((($c | index("create")) != null) != (($c | index("update")) != null))
    | "\($n): path \"\(.key)\" grants [\($c | join(", "))]"' <<<"$doc") || {
    echo "ERROR: cannot parse policy $name" >&2; status=1; continue; }
  if [ -n "$hits" ]; then echo "$hits"; status=1; fi
done < <(jq -r '.data.keys[]?' <<<"$names")
exit $status
