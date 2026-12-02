# MCP OAuth refresh-token families

This guide explains how Panda OAuth Gateway renews the credentials of Model Context Protocol (MCP) clients, why a client is sometimes asked to sign in again, and how to tune the one related setting, `MCP_REFRESH_REPLAY_GRACE`. Read it when you operate MCP routes, when users report unexpected sign-in prompts, or before running Valkey with Sentinel.

## What users and operators experience

An MCP client receives a short-lived access token (up to 15 minutes) and a refresh token. When the access token expires, the client uses the refresh token to get a new pair. Each refresh token works once; the gateway then issues a successor. All the tokens descending from one sign-in form a **family**.

In normal use this is invisible. A client is asked to sign in and consent again when:

| Cause | Why |
| --- | --- |
| 30 days have passed since the original sign-in | A family has a fixed 30-day lifetime. Refreshing does not extend it. |
| An already-used refresh token was presented outside the grace rules below | The gateway treats it as possible token theft and revokes the whole family, including its access tokens. |
| A refresh failed with 503 during a Valkey failover or replica problem | The new tokens may or may not have been saved, so the client cannot know which refresh token is current. |
| Valkey data was lost | All families are gone. |
| The user is no longer on the route's email allowlist | MCP calls are refused with 403. A verified refresh with the current token revokes the family and returns HTTP 400 `invalid_grant`. |

Wrong or random tokens, or a refresh token sent with a different client ID or resource, are simply rejected. They never revoke someone else's family.

## Before you start

You need a working [MCP OAuth route](MCP_OAUTH.md) and an MCP client that refreshes tokens. Test replay and failover only on a disposable deployment: these tests deliberately invalidate credentials.

## 1. Choose the replay grace

Some clients refresh twice in parallel, or retry a refresh whose response was lost. The second attempt presents a refresh token that has just been used. Without tolerance, that would revoke the family and force the user to sign in again.

`MCP_REFRESH_REPLAY_GRACE` sets how long the **immediately previous** refresh token is tolerated after it was used. A tolerated replay still returns `invalid_grant` and issues nothing; it just does not revoke the family.

```dotenv
# Default. Accepts Go durations from 0 to 1h.
MCP_REFRESH_REPLAY_GRACE=15m
```

| Value | Effect |
| --- | --- |
| `15m` (default) | Parallel refreshes and retries do not sign the user out. |
| A shorter value, such as `2m` | Tolerates near-simultaneous refreshes, detects reuse sooner. |
| `0` | Any reuse of a used refresh token revokes the family immediately. |

**The trade-off:** if an attacker steals a refresh token and uses it first, the legitimate client's later attempt looks like a tolerated replay during the grace window. The theft goes undetected and the attacker keeps working credentials until the family expires or is revoked.

**Recommendation:** keep the default for typical MCP clients, where spurious sign-outs are the more common problem. Use `0` or a few minutes when stolen refresh tokens are a bigger concern than occasional re-authorization, and you have checked that your clients do not refresh in parallel. The gateway reads the value at startup, so restart it after changing it. An invalid value (negative, malformed or above `1h`) stops the gateway from starting.

## 2. Verify rotation and recover from errors

For reproducible replay cases use the [Valkey integration tests](DEVELOPMENT.md#2-run-tests-against-real-valkey). For failover use the [Sentinel scripts](DEVELOPMENT.md#4-exercise-sentinel-failover-in-isolation). If you test with a real MCP client, use a throwaway authorization and never print the tokens.

| What happens | Expected result |
| --- | --- |
| The authorization code is exchanged | The client gets one access token and one refresh token. |
| The client refreshes | It gets a new pair and must store the new refresh token. |
| The previous refresh token is replayed within the grace window | `invalid_grant`. The new tokens keep working. |
| An older refresh token is replayed, or the grace window has passed | `invalid_grant`. Every token of that family stops working. |
| The token endpoint returns 503 `temporarily_unavailable` | Treat the state as unknown and start a fresh authorization. The refresh may already have been saved. |

Token issuance, replays and policy denials are logged with the request ID, client ID and user: `oauth_token_issued`, `oauth_token_refreshed`, `oauth_refresh_replay_tolerated`, `oauth_refresh_replay_revoked` or `oauth_refresh_policy_denied`.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Users of one client are signed out after a few minutes or hours | Look for `oauth_refresh_replay_revoked`. Older-token replays mean the client reuses stale tokens; latest-token replays mean the grace window is too short. |
| Token requests return 503 while `/readyz` is 200 | In Sentinel mode, check replica health and Sentinel majority. Readiness only checks a Valkey PING. |
| The gateway refuses to start | Check `MCP_REFRESH_REPLAY_GRACE`, `VALKEY_REFRESH_MIN_REPLICA_ACKS`, `VALKEY_REFRESH_REPLICA_ACK_TIMEOUT` and `VALKEY_TIMEOUT` against the limits in the reference below. |
| Everyone must reauthorize after a Valkey restore | Expected. Restoring a stale backup could also revive revoked tokens, so prefer an empty store. |

## Reference

### Rotation rules

The gateway uses refresh-token rotation with reuse detection, as required for public clients by the [OAuth 2.0 Security Best Current Practice (RFC 9700, section 4.14)](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14).

- Each authorization code creates a new family bound to one client, one MCP resource and one verified Google identity.
- A refresh token is a random 43-character family ID, a dot, and a second random 43-character secret. The family ID alone grants nothing.
- Access tokens are random 43-character opaque values, valid up to 15 minutes and never beyond the family's remaining lifetime. Every request also checks that the family is still active.
- Only SHA-256 fingerprints of tokens are stored. No raw token is persisted.
- Only the immediately previous token is eligible for the grace window. Repeated replays do not restart it. Older tokens, or a replay after the window, revoke the family.
- When the client omits `resource` on refresh, the family's original resource is used.
- The authorization code is consumed before the family is created. If creation fails, the client must start a new authorization.
- Requests already accepted before a revocation can complete. Later requests see the revoked family.

### Atomic state in Valkey

Each family is a Valkey hash plus fingerprint index keys. Creation and rotation run as Lua scripts, so each step is atomic on the primary.

Before rotating, the gateway reads the grant for the verified refresh fingerprint and checks the current route allowlist. On denial, the mutation rechecks the fingerprint and bindings and revokes the family if the token is still current. Revocation prevents any pending pair from being published. If another rotation has already spent the token, the usual replay rules apply. Storage failures return HTTP 503 `temporarily_unavailable`.

A rotation:

1. Checks that the presented token belongs to the named family, with the same client and resource, and that the family is active.
2. If the token is not the current one, applies the grace rules using Valkey's own clock, then either answers with a tolerated replay (no writes) or revokes the family.
3. Writes the successor tokens with lifetimes capped by the family's expiry. With replica acknowledgments or Sentinel quorum enabled, it first **stages** them: staged tokens cannot yet be used.
4. After the acknowledgment and quorum checks pass, a second script **publishes** the staged pair, but only if that exact stage is still pending for the current token. A newer concurrent attempt replaces an older stage.

At publication the family records the previous token, its successor and the time of use; these drive the grace check. Families created by older gateway versions without this data never qualify for grace and are revoked on replay.

### Sentinel quorum and replica acknowledgments

In Sentinel mode, a strict majority of the configured Sentinels must confirm quorum (`SENTINEL CKQUORUM`) before and after each family change. If the check fails before publication, the presented token stays current.

After writing, the gateway waits for replicas to confirm the write (Valkey `WAIT`) on the same connection:

| Variable | Direct default | Sentinel default | Allowed values |
| --- | --- | --- | --- |
| `VALKEY_REFRESH_MIN_REPLICA_ACKS` | `0` | `1` | `0`, `1` or `2` |
| `VALKEY_REFRESH_REPLICA_ACK_TIMEOUT` | `500ms` | `500ms` | Above 0, up to `5s` |

With acknowledgments enabled, `VALKEY_TIMEOUT` must exceed the acknowledgment timeout by at least 250 ms.

- Not enough replicas confirming means 503 `temporarily_unavailable` and no tokens in the response.
- A failure while staging leaves the old refresh token valid: the client can retry later.
- A failure after publication can leave a rotation saved that the client never received. The client must reauthorize.
- Valkey commands are never retried automatically, so a script is never silently run twice. There is no forced promotion and no silent downgrade to fewer acknowledgments.

### Limits

Acknowledgments and quorum checks reduce risk; they do not give strong consistency.

- Valkey replication is asynchronous. A confirmed write can still be lost if the promoted replica missed it.
- A partitioned old primary is not fenced by these checks.
- Acknowledgments do not confirm that data was written to disk.

See also [Valkey Sentinel](https://valkey.io/topics/sentinel/), [Valkey replication](https://valkey.io/topics/replication/) and [High availability](HIGH_AVAILABILITY.md).
