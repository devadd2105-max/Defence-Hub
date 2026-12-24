# Hard cases (graph engine)

| Case | Should | Defence-Hub said | Right? |
|---|---|---|---|
| Same laptop: name in File-Sentry, address in Packet-Trail, asset list given | one incident | one incident | yes |
| Same laptop, but no asset list | one incident | 2 incidents | no |
| Spray, then the same account approves MFA from a new address | one incident | one incident | yes |
| Two laptops beacon to the same new outside address (one campaign) | one incident | one incident | yes |
| Eight unrelated laptops each flagged talking to the office proxy | kept apart | 8 incidents (addr:10.0.0.3 left out as shared) | yes |
| Weak SSH settings on the server that was then broken into | attach it | attached as a weakness | yes |
| Slow attack: brute force, then a backdoor three days later on the same server | one incident | one incident | yes |
| Two different attackers hit the same web server on the same day | kept apart | 2 incidents | yes |
| Same person written two ways: Jun.Patel@acme.example and ACME\jpatel | one incident | one incident | yes |
| Two different people called lee: lee@partner.example (outside) and the account lee | kept apart | 2 incidents | yes |

## Cases written before the graph engine and not used while tuning it

| Case | Should | Defence-Hub said | Right? |
|---|---|---|---|
| Same file seen on two machines by hash | one incident | one incident | yes |
| Staff email as first.last, sign-in as flast, organisation domain seen in DOMAIN\user form | one incident | one incident | yes |
| Low-severity noise on a victim machine hours after a real attack | kept apart | 2 incidents | yes |
| Outside user sam@vendor.example and staff account sam | kept apart | 2 incidents | yes |
| Web attack, web shell, then traffic out two days later from the same server | one incident | one incident | yes |
| Two unrelated high alerts on one busy server a week apart | kept apart | 2 incidents | yes |

## The same cases with the simple engine

| Case | Should | Defence-Hub said | Right? |
|---|---|---|---|
| Same laptop: name in File-Sentry, address in Packet-Trail, asset list given | one incident | one incident | yes |
| Same laptop, but no asset list | one incident | 2 incidents | no |
| Spray, then the same account approves MFA from a new address | one incident | one incident | yes |
| Two laptops beacon to the same new outside address (one campaign) | one incident | one incident | yes |
| Eight unrelated laptops each flagged talking to the office proxy | kept apart | 8 incidents (addr:10.0.0.3 left out as shared) | yes |
| Weak SSH settings on the server that was then broken into | attach it | attached as a weakness | yes |
| Slow attack: brute force, then a backdoor three days later on the same server | one incident | 2 incidents | no |
| Two different attackers hit the same web server on the same day | kept apart | one incident | no |
| Same person written two ways: Jun.Patel@acme.example and ACME\jpatel | one incident | 2 incidents | no |
| Two different people called lee: lee@partner.example (outside) and the account lee | kept apart | one incident | no |

| Case | Should | Defence-Hub said | Right? |
|---|---|---|---|
| Same file seen on two machines by hash | one incident | one incident | yes |
| Staff email as first.last, sign-in as flast, organisation domain seen in DOMAIN\user form | one incident | 2 incidents | no |
| Low-severity noise on a victim machine hours after a real attack | kept apart | one incident | no |
| Outside user sam@vendor.example and staff account sam | kept apart | one incident | no |
| Web attack, web shell, then traffic out two days later from the same server | one incident | 2 incidents | no |
| Two unrelated high alerts on one busy server a week apart | kept apart | 2 incidents | yes |
