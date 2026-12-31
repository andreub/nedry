# The gate: does one push that the approver signed, and refuses anything else. Nedry writes it in the main branch of a
# repository, inside of a workflow. It runs on the machines of GitHub, so it only trusts the settings that it carries.
#
# In this folder: `request` (what was signed), `client`, `auth` and `sig` (the answer of the passkey) and `pack`.
# In the environment: SETTINGS, REPO, MAIN (the default branch), REF (where this workflow is from) and REMOTE.
set -euo pipefail
export LC_ALL=C GIT_TERMINAL_PROMPT=0
no() { echo "::error::nedry: $1"; exit 1; }
of() { jq -r "$1" request; }
setting() { jq -er "$@" <<<"$SETTINGS"; }
hash() { sha256sum | cut -d' ' -f1; }

[ "$REF" = "refs/heads/$MAIN" ] || no "only the workflow of the main branch can push"

# A field that is there twice would be read in two ways: each one that decides something is there once, and is not a group.
fields=$(jq -c --stream 'select(length == 2) | .[0][0]' request 2>/dev/null) || no "the request is not in the form that Nedry writes"
for field in v repo branch old new pack_sha256 expires_at; do
  [ "$(grep -cxF "\"$field\"" <<<"$fields")" = 1 ] || no "the request is not in the form that Nedry writes"
done
[ "$(of '.v')" = 1 ] || no "a request of another version"
# GitHub keeps the capital letters of a name, and Nedry writes it without them.
[ "$(of '.repo')" = "github:${REPO,,}" ] || no "the request is for another repository"

now=$(date +%s) ends=$(of '.expires_at')
[[ "$ends" =~ ^[1-9][0-9]{9}$ ]] || no "the request has no end"
# The host checked the time when the answer came. GitHub may need some minutes to start this.
((ends + 300 > now)) || no "the approval is too old"
((ends <= now + $(setting '.seconds'))) || no "the approval lasts too long"

branch=$(of '.branch') old=$(of '.old // "none"') new=$(of '.new // "none"')
[[ "$old" =~ ^(none|[0-9a-f]{40})$ && "$new" =~ ^(none|[0-9a-f]{40})$ && "$old$new" != nonenone ]] || no "not a commit"
case $branch in
  refs/tags/*) to=$branch kind=tags name=${branch#refs/tags/} ;;
  refs/*) no "not a branch" ;;
  *) to=refs/heads/$branch kind=branches name=$branch ;;
esac
git check-ref-format "$to" || no "not the name of a branch"
[ "$to" != "refs/heads/$MAIN" ] || no "$MAIN only changes through a pull request"
[ "$kind" = branches ] || [ "$old" = none ] || no "a tag is not moved or deleted"

[ "$(jq -r '.pack_sha256' request)" = "$(hash <pack)" ] || no "the pack is not the one that was approved"

# What the passkey signed: this request, on the page of the hub, by somebody who unlocked it.
want=$({ printf 'nedry/v1/push\0'; cat request; } | openssl dgst -sha256 -binary | base64 -w0 | tr '+/' '-_' | tr -d '=')
jq -e --arg want "$want" '.type == "webauthn.get" and .challenge == $want and (.crossOrigin // false) == false' \
  client >/dev/null 2>&1 || no "the approver did not sign this push"
# The settings are public in a public repository: they do not say the address of the hub, only its hash.
[ "$(jq -j .origin client | hash)" = "$(setting '.origin_sha256')" ] || no "signed on another page"
[ "$(head -c 32 auth | od -An -v -tx1 | tr -d ' \n')" = "$(setting '.rp_sha256')" ] || no "signed for another site"
flags=$(tail -c +33 auth | head -c 1 | od -An -v -tu1 | tr -d ' ')
(((${flags:-0} & 5) == 5)) || no "nobody unlocked the passkey"
{ cat auth; openssl dgst -sha256 -binary client; } >signed

# A rule: its branches or tags, and the passkeys of who approves for it. A pattern is a whole name, or a start and `*`.
matches=$(setting --arg name "$name" ".rules[] | select(any(.${kind}[]?; if endswith(\"*\") then .[:-1] as \$start | \$name | startswith(\$start) else . == \$name end)) | .keys[]" 2>/dev/null) || no "$branch is not one of the allowed branches"
signed=
while read -r key; do
  printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$key" >key
  if openssl dgst -sha256 -verify key -signature sig signed >/dev/null 2>&1; then signed=yes; break; fi
done <<<"$matches"
[ "$signed" = yes ] || no "not signed by an approver of $branch"

git init -q --bare r
export GIT_DIR=r
git remote add origin "$REMOTE"
if [ "$new" = none ]; then from=; else
  from=$new
  git fetch -q origin '+refs/heads/*:refs/remotes/origin/*'
  [ "$(tail -c +9 pack | head -c 4 | od -An -v -tx1 | tr -d ' \n')" = 00000000 ] ||
    git index-pack --stdin --strict <pack >/dev/null || no "the pack is damaged"
  git cat-file -e "$new" 2>/dev/null || no "the pack does not have that commit"
fi
lease=$old
[ "$old" != none ] || lease=
if ! git push -q --force-with-lease="$to:$lease" origin "$from:$to"; then
  # Maybe it was done, and only the answer was lost.
  there=$(git ls-remote origin "$to" | cut -f1) || no "GitHub does not answer, so it is not known if $branch moved"
  [ "${there:-none}" = "$new" ] || no "GitHub refused it: $branch moved, or it changes a workflow"
fi
echo "nedry: $branch is at $new"

# GitHub starts nothing by itself after a push made here. A workflow of the main branch can ask to be told, with
# `on: {repository_dispatch: {types: [nedry-push]}}`. It is told after the push, which stays if this fails.
[ "$new" = none ] || jq -nc --arg ref "$to" --arg sha "$new" '{event_type: "nedry-push", client_payload: {$ref, $sha}}' |
  gh api "repos/$REPO/dispatches" --input - >/dev/null || echo "::warning::nedry: the other workflows were not told"
