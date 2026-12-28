#!/usr/bin/env bash
# Sourced by "./lab.sh smoke thehive". Runs both analyzers through Cortex and
# creates a case with an observable in TheHive, as the workflows will do.
EICAR=275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  # harmless antivirus test file

# analyze <analyzer> <type> <value> : prints the short result
analyze() {
  local id job
  expect "analyzers listed" "$(cx_key GET '/api/analyzer?range=all')" >/dev/null
  id=$(jq -r --arg n "$1" '[.[] | select(.name | startswith($n + "_"))][0].id // empty' "$RESP")
  [ -n "$id" ] || die "$1 is not enabled. Run './lab.sh up thehive' again."
  expect "$1 started" "$(BODY=$(jq -n --arg t "$2" --arg d "$3" '{dataType: $t, data: $d, tlp: 0, pap: 0}') cx_key POST "/api/analyzer/$id/run")" >/dev/null
  job=$(jq -r .id "$RESP")
  # The first run also downloads the analyzer image
  curl -s --max-time 620 -H "Authorization: Bearer $CORTEX_API_KEY" "$CX_URL/api/job/$job/waitreport?atMost=10minutes" > "$RESP" || true
  if [ "$(jq -r .status "$RESP")" = Success ]; then
    echo "PASS: $1 on $2 $3"
    jq -r '.report.summary.taxonomies[]? | "      \(.namespace) \(.predicate): \(.value) [\(.level)]"' "$RESP"
  else
    echo "FAIL: $1 on $2 $3"; jq -c '{status, error: (.report.errorMessage // .errorMessage)}' "$RESP"; failed=1
  fi
}

failed=0
say "Cortex analyzers"
analyze OTXQuery hash "$EICAR"
analyze VirusTotal_GetReport hash "$EICAR"

say "TheHive case"
bot() { api "$1" "$TH_URL$2" -H "Authorization: Bearer $THEHIVE_API_KEY"; }
code=$(BODY=$(jq -n '{title: "Smoke test: EICAR hash", description: "Created by lab.sh to check the workflow account.", severity: 1, tlp: 1, pap: 1, tags: ["smoke-test"]}') bot POST /api/v1/case)
expect "case created by the workflow account" "$code"
case_id=$(jq -r ._id "$RESP"); number=$(jq -r .number "$RESP")
code=$(BODY=$(jq -n --arg d "$EICAR" '{dataType: "hash", data: $d, message: "EICAR test file", ioc: true, tags: ["eicar"]}') bot POST "/api/v1/case/$case_id/observable")
expect "observable added" "$code"
echo "PASS: TheHive case #$number"
[ "$failed" = 0 ] || die "At least one analyzer failed."
