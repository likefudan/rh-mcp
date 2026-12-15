#!/bin/bash
# Observe the Robinhood tool surface on the machine that holds the credential,
# and hand GitHub only the sealed result.
#
# This Mac is not a GitHub Actions runner. A runner executes whatever workflow
# asks for its label, from any branch, as the user whose Keychain holds a
# credential that can trade; so anyone able to push a branch could run code
# next to that credential. Instead launchd runs this script from the owner's
# own checkout, which changes only when the owner pulls. Discovery happens
# here, the candidate is encrypted here, and the ciphertext goes to GitHub on
# a short-lived branch. The GitHub-hosted workflow does everything else.
#
# GitHub's `schedule:` trigger cannot see whether this Mac is awake. launchd
# can: a missed StartInterval is re-run at the next wake, so this fires when
# the machine is genuinely up.
#
# Idempotence is checked against GitHub, not against a local state file. A
# state file records what this script believes it did; the API records what
# actually ran, and those differ exactly when something went wrong. So every
# attempt, including "no drift" and a failed local probe, is recorded as one
# run of the workflow, and the run history is what the next invocation reads.
#
# The LaunchAgent invokes this hourly. One successful or active run suppresses
# all later invocations that UTC day. A failed run may be retried, but never
# more than MAX_DAILY_ATTEMPTS times. The Mac is kept awake through the local
# observation and until the dispatched run finishes.
#
# Exit codes: 0 recorded or deliberately skipped, 1 could not decide or failed.

set -euo pipefail

REPO="likefudan/rh-mcp"
WORKFLOW="manifest-refresh.yml"
MAX_DAILY_ATTEMPTS="${RH_MCP_MAX_DAILY_ATTEMPTS:-3}"
RUN_DISCOVERY_ATTEMPTS="${RH_MCP_RUN_DISCOVERY_ATTEMPTS:-180}"
RUN_DISCOVERY_DELAY="${RH_MCP_RUN_DISCOVERY_DELAY:-10}"
RUN_WATCH_ATTEMPTS="${RH_MCP_RUN_WATCH_ATTEMPTS:-120}"
RUN_WATCH_DELAY="${RH_MCP_RUN_WATCH_DELAY:-15}"
LOG_DIR="${HOME}/Library/Logs/rh-mcp"
LOG="${LOG_DIR}/local-refresh-trigger.log"

# The checkout this script lives in is the code that runs. Nothing is fetched.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# launchd gives a minimal PATH; Homebrew and the user's tools are not on it.
export PATH="${RH_MCP_TRIGGER_PATH:-/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${HOME}/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin}"

mkdir -p "${LOG_DIR}"
chmod 700 "${LOG_DIR}" 2>/dev/null || true

say() { printf '%s  %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$1" >>"${LOG}"; }

# A failed invocation tells the owner on Telegram, at most once per UTC day,
# when the Keychain holds telegram-alerts-bot-token and telegram-alerts-chat-id
# (set up from ainvest's deploy/macos/telegram-setup.sh). The token goes to
# curl through stdin, never on a command line. Nothing is sent otherwise.
alert_on_failure() {
  local rc="$1" marker token chat
  [ "${rc}" = "0" ] && return 0
  command -v security >/dev/null 2>&1 || return 0
  marker="${LOG_DIR}/.alerted-$(date -u +%F)"
  [ -f "${marker}" ] && return 0
  token="$(security find-generic-password -s telegram-alerts-bot-token -w 2>/dev/null || true)"
  chat="$(security find-generic-password -s telegram-alerts-chat-id -w 2>/dev/null || true)"
  [ -n "${token}" ] && [ -n "${chat}" ] || return 0
  : >"${marker}"
  printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "${token}" \
    | curl -sS --max-time 10 -o /dev/null -K - \
        --data-urlencode "chat_id=${chat}" \
        --data-urlencode "text=rh-mcp: Mac 上的 Robinhood 工具探测今天没完成，日志在 ~/Library/Logs/rh-mcp/local-refresh-trigger.log" \
    || say "Telegram alert not delivered"
}
trap 'alert_on_failure $?' EXIT

# Keep the log from growing without bound; this runs daily forever.
if [ -f "${LOG}" ] && [ "$(wc -c <"${LOG}")" -gt 262144 ]; then
  tail -c 131072 "${LOG}" >"${LOG}.trimmed" && mv "${LOG}.trimmed" "${LOG}"
fi

if ! command -v gh >/dev/null 2>&1; then
  say "gh not found on PATH; nothing dispatched"
  exit 1
fi
if ! command -v uv >/dev/null 2>&1; then
  say "uv not found on PATH; nothing observed or dispatched"
  exit 1
fi

# Being awake is not being online. A wake-from-sleep run reaches this line
# before Wi-Fi has associated, and a dispatch attempted then fails in a way
# that looks like a credential or permission problem.
if ! curl --silent --show-error --fail --max-time 10 \
      -o /dev/null https://api.github.com/rate_limit 2>/dev/null; then
  say "no network yet; nothing dispatched (launchd will retry hourly)"
  exit 0
fi

today="$(date -u '+%Y-%m-%d')"

# An active or successful run is authoritative completion for today. Failed or
# cancelled runs are attempts, not success: the hourly trigger may retry them
# after the previous run has fully stopped.
active_or_success="$(gh run list --repo "${REPO}" --workflow "${WORKFLOW}" --limit 20 \
  --json createdAt,conclusion,status \
  --jq "[.[] | select(.createdAt[0:10] == \"${today}\" and (.status != \"completed\" or .conclusion == \"success\"))] | length" \
  2>/dev/null || echo "unknown")"

if [ "${active_or_success}" = "unknown" ]; then
  say "could not read run history; nothing dispatched"
  exit 1
fi

if [ "${active_or_success}" -gt 0 ]; then
  say "already ${active_or_success} active/successful run(s) today (${today}); nothing dispatched"
  exit 0
fi

attempts="$(gh run list --repo "${REPO}" --workflow "${WORKFLOW}" --limit 20 \
  --json createdAt \
  --jq "[.[] | select(.createdAt[0:10] == \"${today}\")] | length" \
  2>/dev/null || echo "unknown")"
if [ "${attempts}" = "unknown" ]; then
  say "could not count today's attempts; nothing dispatched"
  exit 1
fi
if [ "${attempts}" -ge "${MAX_DAILY_ATTEMPTS}" ]; then
  say "daily attempt limit reached (${attempts}/${MAX_DAILY_ATTEMPTS}); nothing dispatched"
  exit 1
fi

dispatch_id="$(uuidgen | tr '[:upper:]' '[:lower:]')"
run_title="Robinhood manifest refresh ${dispatch_id}"

# Establish the assertion first. The local observation takes a couple of
# minutes (two discoveries, a minute apart), and the Mac must not sleep under
# it or under the run that reads its result.
caffeinate -dimsu -w "$$" >/dev/null 2>&1 &
wake_pid=$!
/bin/sleep 0.1
if ! kill -0 "${wake_pid}" 2>/dev/null; then
  say "could not establish the macOS wake assertion; refusing to dispatch"
  exit 1
fi
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/rh-mcp-observation.XXXXXX")"
observation_branch=""
run_finished=0
cleanup() {
  local rc=$?
  rm -rf "${work_dir}"
  # The ciphertext branch is only a hand-off. Once the run has finished it has
  # been read; if the run's end was never seen, the branch is left for the run
  # and removed by the next invocation that gets this far.
  if [ -n "${observation_branch}" ] && [ "${run_finished}" = "1" ]; then
    gh api -X DELETE "repos/${REPO}/git/refs/heads/${observation_branch}" >/dev/null 2>&1 \
      || say "could not delete ${observation_branch}; a later invocation will"
  fi
  kill "${wake_pid}" 2>/dev/null || true
  wait "${wake_pid}" 2>/dev/null || true
  alert_on_failure "${rc}"
}
trap cleanup EXIT

# Nothing is active today (checked above), so any hand-off branch still on
# GitHub was left behind by an invocation that could not watch its run end.
stale="$(gh api "repos/${REPO}/git/matching-refs/heads/observation/" \
  --jq '.[].ref' 2>/dev/null || true)"
for ref in ${stale}; do
  case "${ref}" in
    refs/heads/observation/*)
      gh api -X DELETE "repos/${REPO}/git/${ref}" >/dev/null 2>&1 \
        || say "could not delete leftover ${ref#refs/heads/}"
      ;;
  esac
done

# Discovery, on this machine, from this checkout's locked environment. Its
# detailed errors stay in the 0600 diagnostics under ~/Library/Logs/rh-mcp.
fields="${work_dir}/fields"
if uv run --frozen --project "${ROOT}" python "${ROOT}/scripts/manifest_automation.py" \
  observe-locally --repo "${REPO}" --dispatch-id "${dispatch_id}" \
  --work-dir "${work_dir}" --fields-file "${fields}" >/dev/null 2>&1; then
  say "local observation finished"
else
  say "local observation failed; recording the attempt"
fi

field() { sed -n "s/^$1=//p" "${fields}" 2>/dev/null | head -n 1 || true; }
state="$(field state)"
surface_short="$(field surface_short)"
observation_branch="$(field observation_branch)"
case "${state}" in
  no_drift | refresh | review_required | probe_failed) ;;
  *) state="probe_failed" ;;
esac
say "observation state: ${state}"

if ! gh workflow run "${WORKFLOW}" --repo "${REPO}" \
  -f "dispatch_id=${dispatch_id}" -f "state=${state}" \
  -f "surface_short=${surface_short}" \
  -f "observation_branch=${observation_branch}" >/dev/null 2>&1; then
  say "dispatch failed; nothing was started"
  exit 1
fi

run_id=""
probe=0
while [ "${probe}" -lt "${RUN_DISCOVERY_ATTEMPTS}" ]; do
  candidate="$(gh run list --repo "${REPO}" --workflow "${WORKFLOW}" --limit 20 \
    --json databaseId,displayTitle \
    --jq ".[] | select(.displayTitle == \"${run_title}\") | .databaseId" \
    2>/dev/null || echo "unknown")"
  if [ "${candidate}" != "unknown" ] && [ -n "${candidate}" ]; then
    run_id="${candidate}"
    break
  fi
  probe=$((probe + 1))
  sleep "${RUN_DISCOVERY_DELAY}"
done

if [ -z "${run_id}" ]; then
  say "dispatched ${WORKFLOW}, but could not identify its run id"
  exit 1
fi

say "dispatched ${WORKFLOW} as run ${run_id}; holding wake assertion until completion"
watch_probe=0
while [ "${watch_probe}" -lt "${RUN_WATCH_ATTEMPTS}" ]; do
  run_state="$(gh run view "${run_id}" --repo "${REPO}" \
    --json status,conclusion \
    --jq '.status + ":" + (.conclusion // "")' 2>/dev/null || echo "unknown")"
  case "${run_state}" in
    completed:success)
      run_finished=1
      say "run ${run_id} completed successfully"
      exit 0
      ;;
    completed:*)
      run_finished=1
      say "run ${run_id} completed unsuccessfully; a later hourly invocation may retry"
      exit 1
      ;;
    *)
      # A transient API/auth/network failure is not a workflow result. Keep the
      # wake assertion and retry until the workflow's own timeout has elapsed.
      watch_probe=$((watch_probe + 1))
      sleep "${RUN_WATCH_DELAY}"
      ;;
  esac
done

say "run ${run_id} state remained unknown; wake hold expired after bounded monitoring"
exit 1
