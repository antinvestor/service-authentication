# Tenancy ID registry

Every xid introduced by a seed migration is recorded here.
`check-ids.sh` (wired into `make format`) fails if any xid in the SQL files
is missing from this file, or vice versa.

## How to add a new entry

Use `make new-partition NAME=<snake>` or `make new-service NAME=<snake>`;
the scaffolder generates fresh xids and appends rows here automatically.

Never hand-edit xids. Never reuse an xid across rows.

## Carve-out: service-account client_ids

The spec's "xid-only client_id" rule applies to partition public clients
(end-user-facing apps). Service-account `clients.client_id` columns keep
their human-readable form (e.g. `service-authentication`, `service-profile`)
because they are the public identifiers other services target in the `aud`
claim; making them xids would cascade into every consumer's OAuth2 audience
configuration.

## Tenants
| xid | name | file |
|-----|------|------|
| dcnsjsjfukklbt5vbg90 | Tradeflow | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |
| dchut1spf2t1vemum140 | Daymark Development | apps/tenancy/migrations/0001/20261217_partition_daymark_development.sql |
| dchut14pf2t1tsu24so0 | Daymark | apps/tenancy/migrations/0001/20261217_partition_daymark.sql |
| d8gueekpf2tfslum7lmg | Thesa Development | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnojg | Thesa | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjg02z5lbjg | Stawi | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjg09bzz6dg | Stawi Development | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjg02z5lr4g | Stawi AI Builder | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjghdbz96dg | Stawi AI Builder Development | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6q1aekpf2taeg5iovp0 | Ant Investor | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6q1aekpf2taeg5iovqg | Ant Investor Development | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqre0 | Stawi Opportunities | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqrh0 | Stawi Opportunities Development | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |

## Partitions
| xid | tenant | parent | file |
|-----|--------|--------|------|
| dcnsjsjfukklbt5vbg9g | dcnsjsjfukklbt5vbg90 | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |
| dcoc8gbfukknrk9l2is0 | dcnsjsjfukklbt5vbg90 | (container, no parent) | apps/tenancy/migrations/0001/20261227_01_tradeflow_workspaces.sql |
| dchut1spf2t1vemum14g | dchut1spf2t1vemum140 | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20261217_partition_daymark_development.sql |
| dchut14pf2t1tsu24sog | dchut14pf2t1tsu24so0 | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20261217_partition_daymark.sql |
| d8gueekpf2tfslum7ln0 | d8gueekpf2tfslum7lmg | d8gueekpf2tfslum7ln0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnokg | c2f4j7au6s7f91uqnojg | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7b4qekpf2tshigkrv60 | c2f4j7au6s7f91uqnojg | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjg02qk7l1g | 9bsv0s0hijjg02z5lbjg | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjg02qks6i0 | 9bsv0s0hijjg09bzz6dg | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hid5g02qkl7gjg | 9bsv0s0hijjg02z5lr4g | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh40 | 9bsv0s0hijjg02z5lr4g | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjb83qksr20 | 9bsv0s0hijjghdbz96dg | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6q1aekpf2taeg5iovpg | d6q1aekpf2taeg5iovp0 | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6q1aekpf2taeg5iovr0 | d6q1aekpf2taeg5iovqg | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqreg | d7gi6lkpf2t67dlsqre0 | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqrhg | d7gi6lkpf2t67dlsqrh0 | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |

## Clients (OAuth2)
| xid | client_id (xid) | partition | file |
|-----|-----------------|-----------|------|
| dcnsjsjfukklbt5vbgbg | dcnsjsjfukklbt5vbgc0 | dcnsjsjfukklbt5vbg9g | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |
| dcnsk03fukklf9iu9gig | service-tradeflow | (SA: service_tradeflow) | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcinh94pf2tc541s3740 | service-overdo | (SA: service_overdo) | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37b0 | bot-overdo | (SA: bot_overdo) | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dchut1spf2t1vemum16g | dchut1spf2t1vemum170 | dchut1spf2t1vemum14g | apps/tenancy/migrations/0001/20261217_partition_daymark_development.sql |
| dchut14pf2t1tsu24sqg | dchut14pf2t1tsu24sr0 | dchut14pf2t1tsu24sog | apps/tenancy/migrations/0001/20261217_partition_daymark.sql |
| dc90q2bfukkn4jaqk0pg | stawi-dev-billing-sandbox | (SA: stawi_dev_billing_sandbox) | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc8pksrfukkkrchk8kh0 | service-payment-paysafe | (SA: service_payment_paysafe) | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc689rjfukkntmrkk3ag | service-payment-fincra | (SA: service_payment_fincra) | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dbfc76cpf2t8llgjlgp0 | service-notification-ussd | (SA: service_notification_ussd) | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| db5iu14pf2t15n40lj2g | settlement | (SA: service_settlement) | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5itnspf2tft2pp30e0 | finance | (SA: service_finance) | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| datmso4pf2t98sc6rov0 | service-payment-flutterwave | (SA: service_payment_flutterwave) | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| daid3uspf2t8dfvkjnl0 | service-manufacturing | (SA: service_manufacturing) | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daend44pf2t8c15rs7vg | service-notification-integration-whatsapp | (SA: service_notification_whatsapp) | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daaltq4pf2tb6me3uap0 | imports | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| d8gueekpf2tfslum7lp0 | d8gueekpf2tfslum7lpg | d8gueekpf2tfslum7ln0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnom0 | c2f4j7au6s7f91uqnomg | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7b4qekpf2tshigkrv80 | d7b4qekpf2tshigkrv8g | d7b4qekpf2tshigkrv60 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6l82t4pf2t82gudn7tg | d6qbqdkpf2t52mcunf40 | 9bsv0s0hijjg02qk7l1g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6l82t4pf2t82gudn7u0 | d6qbqdkpf2t52mcunf4g | 9bsv0s0hijjg02qks6i0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6l82t4pf2t82gudn7ug | d6qbqdkpf2t52mcunf50 | 9bsv0s0hid5g02qkl7gjg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6l82t4pf2t82gudn7v0 | d6qbqdkpf2t52mcunf5g | 9bsv0s0hijjb83qksr20 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6q1aekpf2taeg5iovq0 | d6qbqdkpf2t52mcunf60 | d6q1aekpf2taeg5iovpg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d6q1aekpf2taeg5iovrg | d6qbqdkpf2t52mcunf6g | d6q1aekpf2taeg5iovr0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqrgg | d7is2kspf2t7cl19qlp0 | d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6ncpf2t7oh5akfr0 | d7is2kspf2t7cl19qlpg | d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnoog | service-authentication | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnopg | service-profile | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnorg | service-tenancy | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnotg | service-notification | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnovg | service-device | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp1g | service-settings | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp3g | service-payment | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp5g | service-payment-jenga | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp7g | service-ledger | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp9g | service-billing | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpbg | service-files | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpdg | service-chat-drone | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpfg | service-chat-gateway | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnplg | trustage | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpng | service-notification-integration-africastalking | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnppg | service-notification-integration-emailsmtp | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnprg | synchronise-partitions | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnptg | service-identity | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpvg | service-loans | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq3g | service-funding | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq5g | service-savings | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq7g | service-operations | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq9g | service-seed | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnqbg | service-stawi | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d87bdkcpf2t58bn6vaeg | service-limits | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d87bdkcpf2t58bn6vag0 | operations-formstore | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d87bdkcpf2t58bn6vahg | operations-queuestore | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8as62bvfo145u8bon3g | service-fort | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8le7qspf2t8u08dff3g | service-payment-pawapay | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8lt2gkpf2t1ql3csd1g | service-payment-checkout | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d9lemh4pf2t9nfnavkag | service-chat-agent | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9ubvfcpf2tcpcf6c8jg | service-calendar | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8r0 | service-ats | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |

## Service accounts
| xid | profile_id (placeholder) | client | file |
|-----|--------------------------|--------|------|
| dcnsk03fukklf9iu9gj0 | dcnsk03fukklf9iu9gjg | dcnsk03fukklf9iu9gig | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcinh94pf2tc541s374g | dcinh94pf2tc541s3750 | dcinh94pf2tc541s3740 | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37bg | dcinh94pf2tc541s37c0 | dcinh94pf2tc541s37b0 | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dc90q2bfukkn4jaqk0qg | dc90q2bfukkn3np2h1s0 | dc90q2bfukkn4jaqk0pg | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc8pksrfukkkrchk8khg | dc8pksrfukkkrchk8ki0 | dc8pksrfukkkrchk8kh0 | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc689rjfukkntmrkk3bg | dc689pjfukknnoahohm0 | dc689rjfukkntmrkk3ag | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dbfc76cpf2t8llgjlgq0 | dbfc74kpf2t8jtt127bg | dbfc76cpf2t8llgjlgp0 | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| db5iu14pf2t15n40lj30 | db5iu14pf2t15n40lj40 | db5iu14pf2t15n40lj2g | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5itnspf2tft2pp30eg | db5itnspf2tft2pp30fg | db5itnspf2tft2pp30e0 | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| datmso4pf2t98sc6rovg | d9flwbotprof00000001 | datmso4pf2t98sc6rov0 | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| daid3uspf2t8dfvkjnm0 | daid38spf2t72pqigk80 | daid3uspf2t8dfvkjnl0 | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daend44pf2t8c15rs80g | daenc7kpf2t8pa1q04hg | daend44pf2t8c15rs7vg | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daaltq4pf2tb6me3uaq0 | daalssspf2tbp6p7ekrg | daaltq4pf2tb6me3uap0 | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| c2f4j7au6s7f91uqnolg | d75qclkpf2t1uum8ij40 | c2f4j7au6s7f91uqnoog | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnoqg | d75qclkpf2t1uum8ij4g | c2f4j7au6s7f91uqnopg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnosg | d75qclkpf2t1uum8ij50 | c2f4j7au6s7f91uqnorg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnoug | d75qclkpf2t1uum8ij5g | c2f4j7au6s7f91uqnotg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp0g | d75qclkpf2t1uum8ij60 | c2f4j7au6s7f91uqnovg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp2g | d75qclkpf2t1uum8ij6g | c2f4j7au6s7f91uqnp1g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp4g | d75qclkpf2t1uum8ij70 | c2f4j7au6s7f91uqnp3g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp6g | d75qclkpf2t1uum8ij7g | c2f4j7au6s7f91uqnp5g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnp8g | d75qclkpf2t1uum8ij80 | c2f4j7au6s7f91uqnp7g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpag | d75qclkpf2t1uum8ij8g | c2f4j7au6s7f91uqnp9g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpcg | d75qclkpf2t1uum8ij90 | c2f4j7au6s7f91uqnpbg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpeg | d75qclkpf2t1uum8ij9g | c2f4j7au6s7f91uqnpdg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpgg | d75qclkpf2t1uum8ija0 | c2f4j7au6s7f91uqnpfg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpmg | d75qclkpf2t1uum8ijbg | c2f4j7au6s7f91uqnplg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpog | d75qclkpf2t1uum8ijc0 | c2f4j7au6s7f91uqnpng | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpqg | d75qclkpf2t1uum8ijcg | c2f4j7au6s7f91uqnppg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpsg | synchronise_partitions | c2f4j7au6s7f91uqnprg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnpug | d75qclkpf2t1uum8ijdg | c2f4j7au6s7f91uqnptg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq0g | d75qclkpf2t1uum8ije0 | c2f4j7au6s7f91uqnpvg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq4g | d75qclkpf2t1uum8ijf0 | c2f4j7au6s7f91uqnq3g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq6g | d75qclkpf2t1uum8ijfg | c2f4j7au6s7f91uqnq5g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnq8g | d75qclkpf2t1uum8ijg0 | c2f4j7au6s7f91uqnq7g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnqag | d75qclkpf2t1uum8ijgg | c2f4j7au6s7f91uqnq9g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnqcg | d75qclkpf2t1uum8ijh0 | c2f4j7au6s7f91uqnqbg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d87bdkcpf2t58bn6vaf0 | d87bdkcpf2t58bn6vafg | d87bdkcpf2t58bn6vaeg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d87bdkcpf2t58bn6vagg | d87bdkcpf2t58bn6vah0 | d87bdkcpf2t58bn6vag0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d87bdkcpf2t58bn6vai0 | d87bdqcpf2t5b0c3bgbg | d87bdkcpf2t58bn6vahg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9pb0 | d86tt34pf2tddudk9pbg | d86tt34pf2tddudk9pag | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9pcg | d86tt34pf2tddudk9pd0 | d86tt34pf2tddudk9pc0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9pe0 | d86tt34pf2tddudk9peg | d86tt34pf2tddudk9pdg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9pfg | d86tt34pf2tddudk9pg0 | d86tt34pf2tddudk9pf0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9plg | d86tt34pf2tddudk9pm0 | d86tt34pf2tddudk9pl0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9pn0 | d86tt34pf2tddudk9png | d86tt34pf2tddudk9pmg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9pog | d86tt34pf2tddudk9pp0 | d86tt34pf2tddudk9po0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9pq0 | d86tt34pf2tddudk9pqg | d86tt34pf2tddudk9ppg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9prg | d86tt34pf2tddudk9ps0 | d86tt34pf2tddudk9pr0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8le7qspf2t8u08dff40 | d8le7qspf2t8u08dff4g | d8le7qspf2t8u08dff3g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8lt2gkpf2t1ql3csd20 | d8lt2gkpf2t1ql3csd2g | d8lt2gkpf2t1ql3csd1g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9q00 | d86tt34pf2tddudk9q0g | d86tt34pf2tddudk9pvg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9q1g | d86tt34pf2tddudk9q20 | d86tt34pf2tddudk9q10 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9q30 | d86tt34pf2tddudk9q3g | d86tt34pf2tddudk9q2g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9q4g | d86tt34pf2tddudk9q50 | d86tt34pf2tddudk9q40 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9q60 | d86tt34pf2tddudk9q6g | d86tt34pf2tddudk9q5g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d86tt34pf2tddudk9q7g | d86tt34pf2tddudk9q80 | d86tt34pf2tddudk9q70 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8as62fieol45uar4okg | d8as6297jdi45ufqlh70 | d8as62bvfo145u8bon3g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d9lemh4pf2t9nfnavkbg | d9lemh4pf2t9nfnavkcg | d9lemh4pf2t9nfnavkag | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9ubvfcpf2tcpcf6c8k0 | d9ubvfcpf2tcpcf6c8kg | d9ubvfcpf2tcpcf6c8jg | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8rg | d9ubvfcpf2tcpcf6c8s0 | d9ubvfcpf2tcpcf6c8r0 | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |

## Referenced profile IDs
| xid | what | file |
|-----|------|------|
| d9flwbotprof00000001 | service_payment_flutterwave bot profile (pre-existing in profile service; hand-assigned, not an rs/xid) | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |

## Partition roles
| xid | role | partition | file |
|-----|------|-----------|------|
| dcnsjsjfukklbt5vbgb0 | member | dcnsjsjfukklbt5vbg9g | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |
| dcnsjsjfukklbt5vbgag | admin  | dcnsjsjfukklbt5vbg9g | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |
| dcnsjsjfukklbt5vbga0 | owner  | dcnsjsjfukklbt5vbg9g | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |
| dchut1spf2t1vemum160 | member | dchut1spf2t1vemum14g | apps/tenancy/migrations/0001/20261217_partition_daymark_development.sql |
| dchut1spf2t1vemum15g | admin  | dchut1spf2t1vemum14g | apps/tenancy/migrations/0001/20261217_partition_daymark_development.sql |
| dchut1spf2t1vemum150 | owner  | dchut1spf2t1vemum14g | apps/tenancy/migrations/0001/20261217_partition_daymark_development.sql |
| dchut14pf2t1tsu24sq0 | member | dchut14pf2t1tsu24sog | apps/tenancy/migrations/0001/20261217_partition_daymark.sql |
| dchut14pf2t1tsu24spg | admin  | dchut14pf2t1tsu24sog | apps/tenancy/migrations/0001/20261217_partition_daymark.sql |
| dchut14pf2t1tsu24sp0 | owner  | dchut14pf2t1tsu24sog | apps/tenancy/migrations/0001/20261217_partition_daymark.sql |
| d8gueekpf2tfslum7log | member | d8gueekpf2tfslum7ln0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8gueekpf2tfslum7lo0 | admin  | d8gueekpf2tfslum7ln0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d8gueekpf2tfslum7lng | owner  | d8gueekpf2tfslum7ln0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| c2f4j7au6s7f91uqnol0 | owner  | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7b4qekpf2tshigkrv70 | owner  | d7b4qekpf2tshigkrv60 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjg02qk7l20 | owner  | 9bsv0s0hijjg02qk7l1g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjg02qks6j0 | owner  | 9bsv0s0hijjg02qks6i0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hid5g02qkl7h0 | owner  | 9bsv0s0hid5g02qkl7gjg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| 9bsv0s0hijjb83qksr30 | owner  | 9bsv0s0hijjb83qksr20 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqrf0 | owner  | d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqrfg | admin  | d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqrg0 | member | d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqri0 | owner  | d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6lkpf2t67dlsqrig | admin  | d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7gi6ncpf2t7oh5akfqg | member | d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfgt0 | admin  | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfgtg | member | c2f4j7au6s7f91uqnokg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfgu0 | admin  | d7b4qekpf2tshigkrv60 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfgug | member | d7b4qekpf2tshigkrv60 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfgv0 | owner  | d6q1aekpf2taeg5iovpg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfgvg | admin  | d6q1aekpf2taeg5iovpg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh00 | member | d6q1aekpf2taeg5iovpg | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh0g | owner  | d6q1aekpf2taeg5iovr0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh10 | admin  | d6q1aekpf2taeg5iovr0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh1g | member | d6q1aekpf2taeg5iovr0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh20 | admin  | 9bsv0s0hijjg02qk7l1g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh2g | member | 9bsv0s0hijjg02qk7l1g | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh30 | admin  | 9bsv0s0hijjg02qks6i0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh3g | member | 9bsv0s0hijjg02qks6i0 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh4g | admin  | d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh50 | member | d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh5g | admin  | 9bsv0s0hijjb83qksr20 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |
| d7j42dspf2tfev9jfh60 | member | 9bsv0s0hijjb83qksr20 | apps/tenancy/migrations/0001/20260704_01_greenfield_seed.sql |

## Service chat-agent seed extras
| xid | what | file |
|-----|------|------|
| d9lemh4pf2t9nfnavkag | client row id | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemh4pf2t9nfnavkbg | service account | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemh4pf2t9nfnavkcg | profile placeholder | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemh4pf2t9nfnavkc0 | authorization policy | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr00 | oauth recipient chat-agent | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr0g | oauth recipient profile | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr10 | oauth recipient tenancy | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr1g | oauth recipient notification | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr20 | auth grant service_chat_agent | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr2g | perm chat_agent_view | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr30 | perm chat_agent_manage | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |
| d9lemn4pf2t9a621dr3g | perm chat_agent_turn | apps/tenancy/migrations/0001/20260730_01_service_chat_agent.sql |

## Matching chat-agent audience (2026-08-06)
| xid | what | file |
|-----|------|------|
| d9mchat1matchaud0001 | oauth recipient matching→chat-agent | apps/tenancy/migrations/0001/20260806_01_matching_chat_agent_audience.sql |
| d9mchat1matchaud0002 | oauth recipient matching→checkout | apps/tenancy/migrations/0001/20260806_01_matching_chat_agent_audience.sql |
| d9mchat1matchgrant001 | auth grant matching service_chat_agent | apps/tenancy/migrations/0001/20260806_01_matching_chat_agent_audience.sql |
| d9mchat1matchperm0001 | perm chat_agent_view (matching) | apps/tenancy/migrations/0001/20260806_01_matching_chat_agent_audience.sql |
| d9mchat1matchperm0002 | perm chat_agent_manage (matching) | apps/tenancy/migrations/0001/20260806_01_matching_chat_agent_audience.sql |
| d9mchat1matchperm0003 | perm chat_agent_turn (matching) | apps/tenancy/migrations/0001/20260806_01_matching_chat_agent_audience.sql |

## Service calendar + ATS (2026-08-12)
| xid | what | file |
|-----|------|------|
| d9ubvfcpf2tcpcf6c8jg | client service-calendar | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8k0 | SA service_calendar | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8kg | profile placeholder calendar | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8l0 | policy calendar | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8lg | recipient /calendar | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8m0 | recipient /profile | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8mg | recipient /tenancy | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8n0 | grant service_calendar | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8ng | perm calendar_resource_view | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8o0 | perm calendar_resource_manage | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8og | perm calendar_availability_manage | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8p0 | perm calendar_slot_view | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8pg | perm calendar_booking_view | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8q0 | perm calendar_booking_manage | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8qg | perm calendar_sync_manage | apps/tenancy/migrations/0001/20260812_01_service_calendar.sql |
| d9ubvfcpf2tcpcf6c8r0 | client service-ats | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8rg | SA service_ats | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8s0 | profile placeholder ats | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8sg | policy ats | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8t0 | recipient ATS /ats | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8tg | recipient ATS /calendar | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8u0 | recipient ATS /profile | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8ug | recipient ATS /tenancy | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8v0 | recipient ATS /notification | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c8vg | grant service_ats | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c900 | grant ATS→service_calendar | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c90g | perm ats_dashboard_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c910 | perm ats_job_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c91g | perm ats_job_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c920 | perm ats_application_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c92g | perm ats_application_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c930 | perm ats_interview_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c93g | perm ats_interview_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c940 | perm ats_talent_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c94g | perm ats_talent_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c950 | perm ats_availability_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c95g | perm ats_ai_use | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c960 | perm ats_hire | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvfcpf2tcpcf6c96g | perm ats_publish | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8moomg | perm ATS calendar_resource_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8moon0 | perm ATS calendar_resource_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8moong | perm ATS calendar_availability_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8mooo0 | perm ATS calendar_slot_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8mooog | perm ATS calendar_booking_view | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8moop0 | perm ATS calendar_booking_manage | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8moopg | SPA prod /ats audience | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |
| d9ubvjcpf2tcrc8mooq0 | SPA dev /ats audience | apps/tenancy/migrations/0001/20260812_02_service_ats.sql |

## Service imports (service_imports SA) (2026-08-31)
| xid | what | file |
|-----|------|------|
| daaltq4pf2tb6me3uap0 | client imports | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb6me3uaq0 | SA service_imports | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daalssspf2tbp6p7ekrg | profile placeholder imports | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb6me3uaqg | policy imports | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vshg | recipient /profile | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsi0 | recipient /tenancy | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsig | grant service_imports | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daan2nkpf2t03l5g386g | recipient /trustage | apps/tenancy/migrations/0001/20260831_02_service_imports_trustage.sql |
| daan2nkpf2t03l5g3870 | grant service_trustage | apps/tenancy/migrations/0001/20260831_02_service_imports_trustage.sql |
| daan2nkpf2t03l5g387g | perm workflow_manage | apps/tenancy/migrations/0001/20260831_02_service_imports_trustage.sql |
| daan2nkpf2t03l5g3880 | perm workflow_view | apps/tenancy/migrations/0001/20260831_02_service_imports_trustage.sql |
| daaltq4pf2tb7p83vsj0 | perm acquisition_authorize | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsjg | perm analytics_view | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsk0 | perm orders_update | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vskg | perm orders_view | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsl0 | perm payments_create | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vslg | perm payments_update | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsm0 | perm payments_view | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsmg | perm quotes_create | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsn0 | perm quotes_update | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsng | perm quotes_view | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vso0 | perm requests_update | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsog | perm requests_view | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsp0 | perm transactions_update | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vspg | perm transactions_view | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsq0 | perm vehicles_create | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsqg | perm vehicles_delete | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsr0 | perm vehicles_update | apps/tenancy/migrations/0001/20260831_service_imports.sql |
| daaltq4pf2tb7p83vsrg | perm vehicles_view | apps/tenancy/migrations/0001/20260831_service_imports.sql |

## Stawi Imports Web (prod + dev) (2026-08-30)
| xid | what | file |
|-----|------|------|
| daa7eagthrqitmq00000 | tenant Stawi Imports (prod) | apps/tenancy/migrations/0001/20260830_01_stawi_imports_web_production.sql |
| daa7eagthrqitmq0000g | partition Stawi Imports (prod) | apps/tenancy/migrations/0001/20260830_01_stawi_imports_web_production.sql |
| daa7eagthrqitmq00010 | client row Stawi Imports Web (prod) | apps/tenancy/migrations/0001/20260830_01_stawi_imports_web_production.sql |
| daa7eagthrqitmq0001g | client_id Stawi Imports Web (prod) | apps/tenancy/migrations/0001/20260830_01_stawi_imports_web_production.sql |
| daa7eagthrqitmq00040 | SPA prod /imports audience | apps/tenancy/migrations/0001/20260830_01_stawi_imports_web_production.sql |
| daa7eagthrqitmq0004g | SPA prod /profile audience | apps/tenancy/migrations/0001/20260830_01_stawi_imports_web_production.sql |
| daa7eagthrqitmq00020 | tenant Stawi Imports Development | apps/tenancy/migrations/0001/20260830_02_stawi_imports_web_development.sql |
| daa7eagthrqitmq0002g | partition Stawi Imports Development | apps/tenancy/migrations/0001/20260830_02_stawi_imports_web_development.sql |
| daa7eagthrqitmq00030 | client row Stawi Imports Development | apps/tenancy/migrations/0001/20260830_02_stawi_imports_web_development.sql |
| daa7eagthrqitmq0003g | client_id Stawi Imports Development | apps/tenancy/migrations/0001/20260830_02_stawi_imports_web_development.sql |
| daa7eagthrqitmq00050 | SPA dev /imports audience | apps/tenancy/migrations/0001/20260830_02_stawi_imports_web_development.sql |
| daa7eagthrqitmq0005g | SPA dev /profile audience | apps/tenancy/migrations/0001/20260830_02_stawi_imports_web_development.sql |

## Stawi Imports identity & tenancy access (2026-09-01)
| xid | what | file |
|-----|------|------|
| daa7eagthrqitmq00060 | SPA prod /identity audience | apps/tenancy/migrations/0001/20260901_01_stawi_imports_identity_audience.sql |
| daa7eagthrqitmq0006g | SPA dev /identity audience | apps/tenancy/migrations/0001/20260901_01_stawi_imports_identity_audience.sql |
| daa7eagthrqitmq00070 | SPA prod /tenancy audience | apps/tenancy/migrations/0001/20260901_02_stawi_imports_tenancy_audience.sql |
| daa7eagthrqitmq0007g | SPA dev /tenancy audience | apps/tenancy/migrations/0001/20260901_02_stawi_imports_tenancy_audience.sql |
| daaour1f39n0ifkgrv31 | service_imports SA /identity audience | apps/tenancy/migrations/0001/20260901_03_service_imports_identity.sql |
| daaomolp4gr0qukc6sbi | service_imports SA grant service_identity partition_tree | apps/tenancy/migrations/0001/20260901_03_service_imports_identity.sql |
| daaod4dssiicthalhbah | service_imports SA permit workforce_member_view | apps/tenancy/migrations/0001/20260901_03_service_imports_identity.sql |
| daaolf7gln59nje4cd1b | service_imports SA permit team_view | apps/tenancy/migrations/0001/20260901_03_service_imports_identity.sql |
| daao7mg15br87bq1h5ia | service_imports SA permit team_membership_view | apps/tenancy/migrations/0001/20260901_03_service_imports_identity.sql |

## service_commerce, service_procurement, trustage commerce access (2026-09-06)
| xid | name | file |
|-----|------|------|
| daeltdcpf2t6p29e33f0 | service_commerce service account | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33fg | service_commerce SA placeholder profile | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33eg | service_commerce SA placeholder profile | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33g0 | service_commerce SA authorization policy | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33k0 | service_commerce SA grant service_commerce partition_tree | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33kg | service_commerce SA grant service_checkout partition_tree | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33l0 | service_commerce SA grant service_ledger partition_tree | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33lg | service_commerce SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33m0 | service_commerce SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33mg | service_commerce SA permit shop_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33n0 | service_commerce SA permit shops_list | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33ng | service_commerce SA permit product_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33o0 | service_commerce SA permit order_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33og | service_commerce SA permit order_manage | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33p0 | service_commerce SA permit ledger_post | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33pg | service_commerce SA permit checkout_session_create | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33q0 | service_commerce SA permit checkout_session_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33qg | service_commerce SA permit ledger_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33r0 | service_commerce SA permit ledger_manage | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33rg | service_commerce SA permit account_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33s0 | service_commerce SA permit account_manage | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33sg | service_commerce SA permit transaction_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33t0 | service_commerce SA permit transaction_manage | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33tg | service_commerce SA permit book_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33u0 | service_commerce SA permit book_manage | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33ug | service_commerce SA permit notification_send | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33v0 | service_commerce SA permit template_manage | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33vg | service_commerce SA permit template_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e3400 | service_commerce SA permit workflow_view | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e340g | service_commerce SA permit workflow_manage | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e341g | service_procurement service account | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3420 | service_procurement SA placeholder profile | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3410 | service_procurement SA placeholder profile | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e342g | service_procurement SA authorization policy | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e344g | service_procurement SA grant service_procurement partition_tree | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3450 | service_procurement SA permit supplier_view | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e345g | service_procurement SA permit supplier_manage | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3460 | service_procurement SA permit purchase_order_view | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e346g | service_procurement SA permit purchase_order_create | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3470 | service_procurement SA permit purchase_order_submit | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e347g | service_procurement SA permit purchase_order_cancel | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3480 | service_procurement SA permit goods_receipt_view | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e348g | service_procurement SA permit goods_receipt_create | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3490 | trustage SA grant service_commerce partition_tree | apps/tenancy/migrations/0001/20260906_03_trustage_commerce.sql |
| daeltdcpf2t6p29e34a0 | trustage SA permit ledger_post | apps/tenancy/migrations/0001/20260906_03_trustage_commerce.sql |
| daeltdcpf2t6p29e34ag | trustage SA permit shops_list | apps/tenancy/migrations/0001/20260906_03_trustage_commerce.sql |
| dadbslspf2t8u24o8r1g | service_imports SA /files audience | apps/tenancy/migrations/0001/20260904_02_service_imports_files.sql |
| dadbslspf2t8u24o8r20 | service_imports SA grant service_file partition_tree | apps/tenancy/migrations/0001/20260904_02_service_imports_files.sql |
| dadbslspf2t8u24o8r2g | service_imports SA permit content_upload | apps/tenancy/migrations/0001/20260904_02_service_imports_files.sql |
| dadbslspf2t8u24o8r30 | service_imports SA permit content_view | apps/tenancy/migrations/0001/20260904_02_service_imports_files.sql |
| dadbslspf2t8u24o8r3g | service_imports SA permit content_manage | apps/tenancy/migrations/0001/20260904_02_service_imports_files.sql |
| dadbslspf2t8u24o8r40 | service_imports SA permit content_delete | apps/tenancy/migrations/0001/20260904_02_service_imports_files.sql |
| dadbol4pf2t2qn50nh0g | service_imports SA /notification audience | apps/tenancy/migrations/0001/20260904_service_imports_notification.sql |
| dadbol4pf2t2qn50nh10 | service_imports SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20260904_service_imports_notification.sql |
| dadbol4pf2t2qn50nh1g | service_imports SA permit template_manage | apps/tenancy/migrations/0001/20260904_service_imports_notification.sql |
| dadbol4pf2t2qn50nh20 | service_imports SA permit notification_send | apps/tenancy/migrations/0001/20260904_service_imports_notification.sql |
| daeltdcpf2t6p29e33gg | service_commerce SA /commerce audience | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33h0 | service_commerce SA /tenancy audience | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33hg | service_commerce SA /profile audience | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33i0 | service_commerce SA /checkout audience | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33ig | service_commerce SA /ledger audience | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33j0 | service_commerce SA /notification audience | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e33jg | service_commerce SA /trustage audience | apps/tenancy/migrations/0001/20260906_01_service_commerce.sql |
| daeltdcpf2t6p29e3430 | service_procurement SA /procurement audience | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e343g | service_procurement SA /tenancy audience | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e3440 | service_procurement SA /profile audience | apps/tenancy/migrations/0001/20260906_02_service_procurement.sql |
| daeltdcpf2t6p29e349g | trustage SA /commerce audience | apps/tenancy/migrations/0001/20260906_03_trustage_commerce.sql |
| d94lkmcpf2t39vdkp1f0 | trustage SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20260906_03_trustage_commerce.sql |

## service_notification_whatsapp integration SA (2026-09-06)
| xid | name | file |
|-----|------|------|
| daend4kpf2t8cmavmue0 | service_notification_whatsapp SA audience https://api.stawi.org/notification | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmueg | service_notification_whatsapp SA audience https://api.stawi.org/profile | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuf0 | service_notification_whatsapp SA audience https://api.stawi.org/settings | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmufg | service_notification_whatsapp SA audience https://api.stawi.org/tenancy | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend44pf2t8c15rs810 | service_notification_whatsapp SA authorization policy | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmug0 | service_notification_whatsapp SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmugg | service_notification_whatsapp SA permit notification_release | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuh0 | service_notification_whatsapp SA permit notification_search | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuhg | service_notification_whatsapp SA permit notification_send | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmui0 | service_notification_whatsapp SA permit notification_status_update | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuig | service_notification_whatsapp SA permit notification_status_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuj0 | service_notification_whatsapp SA permit template_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmujg | service_notification_whatsapp SA permit template_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuk0 | service_notification_whatsapp SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmukg | service_notification_whatsapp SA permit address_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmul0 | service_notification_whatsapp SA permit contact_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmulg | service_notification_whatsapp SA permit profile_create | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmum0 | service_notification_whatsapp SA permit profile_merge | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmumg | service_notification_whatsapp SA permit profile_update | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmun0 | service_notification_whatsapp SA permit profile_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmung | service_notification_whatsapp SA permit relationship_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuo0 | service_notification_whatsapp SA permit relationship_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuog | service_notification_whatsapp SA permit roster_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmup0 | service_notification_whatsapp SA permit roster_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmupg | service_notification_whatsapp SA grant service_setting partition_tree | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuq0 | service_notification_whatsapp SA permit setting_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuqg | service_notification_whatsapp SA permit setting_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmur0 | service_notification_whatsapp SA grant service_tenancy partition_tree | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmurg | service_notification_whatsapp SA permit access_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmus0 | service_notification_whatsapp SA permit access_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmusg | service_notification_whatsapp SA permit client_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmut0 | service_notification_whatsapp SA permit client_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmutg | service_notification_whatsapp SA permit page_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuu0 | service_notification_whatsapp SA permit page_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuug | service_notification_whatsapp SA permit partition_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuv0 | service_notification_whatsapp SA permit partition_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmuvg | service_notification_whatsapp SA permit permission_grant | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmv00 | service_notification_whatsapp SA permit role_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmv0g | service_notification_whatsapp SA permit service_account_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmv10 | service_notification_whatsapp SA permit service_account_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmv1g | service_notification_whatsapp SA permit tenant_manage | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |
| daend4kpf2t8cmavmv20 | service_notification_whatsapp SA permit tenant_view | apps/tenancy/migrations/0001/20260906_05_service_notification_whatsapp.sql |

## service_manufacturing SA (2026-09-12)
| xid | purpose | file |
|-----|---------|------|
| daid3v4pf2t8dv11qcd0 | service_manufacturing SA recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcdg | service_manufacturing SA recipient https://api.stawi.org/tenancy | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3uspf2t8dfvkjnmg | service_manufacturing SA authorization policy | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qce0 | service_manufacturing SA grant service_manufacturing partition_tree | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qceg | service_manufacturing SA permission batch_complete | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcf0 | service_manufacturing SA permission batch_operate | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcfg | service_manufacturing SA permission batch_override | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcg0 | service_manufacturing SA permission batch_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcgg | service_manufacturing SA permission cleaning_perform | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qch0 | service_manufacturing SA permission cleaning_verify | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qchg | service_manufacturing SA permission costing_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qci0 | service_manufacturing SA permission costing_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcig | service_manufacturing SA permission demand_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcj0 | service_manufacturing SA permission demand_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcjg | service_manufacturing SA permission environment_alarm_acknowledge | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qck0 | service_manufacturing SA permission environment_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qckg | service_manufacturing SA permission environment_record | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcl0 | service_manufacturing SA permission environment_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qclg | service_manufacturing SA permission equipment_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcm0 | service_manufacturing SA permission equipment_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcmg | service_manufacturing SA permission inspection_override | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcn0 | service_manufacturing SA permission inspection_perform | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcng | service_manufacturing SA permission inspection_template_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qco0 | service_manufacturing SA permission inspection_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcog | service_manufacturing SA permission inventory_adjust | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcp0 | service_manufacturing SA permission inventory_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcpg | service_manufacturing SA permission inventory_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcq0 | service_manufacturing SA permission label_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcqg | service_manufacturing SA permission maintenance_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcr0 | service_manufacturing SA permission plan_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcrg | service_manufacturing SA permission plan_validate | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcs0 | service_manufacturing SA permission plan_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcsg | service_manufacturing SA permission recall_initiate | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qct0 | service_manufacturing SA permission recall_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qctg | service_manufacturing SA permission recall_resolve | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcu0 | service_manufacturing SA permission recipe_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcug | service_manufacturing SA permission recipe_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcv0 | service_manufacturing SA permission shelf_life_manage | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qcvg | service_manufacturing SA permission shelf_life_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qd00 | service_manufacturing SA permission trace_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qd0g | service_manufacturing SA permission waste_dispose | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qd10 | service_manufacturing SA permission waste_record | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |
| daid3v4pf2t8dv11qd1g | service_manufacturing SA permission waste_view | apps/tenancy/migrations/0001/20260912_01_service_manufacturing.sql |

## service_payment_flutterwave integration SA (2026-09-29)
| xid | purpose | file |
|-----|---------|------|
| datmso4pf2t98sc6rp0g | service_payment_flutterwave SA recipient https://api.stawi.org/notification | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp10 | service_payment_flutterwave SA recipient https://api.stawi.org/payment | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp1g | service_payment_flutterwave SA recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp20 | service_payment_flutterwave SA recipient https://api.stawi.org/tenancy | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp00 | service_payment_flutterwave SA authorization policy | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp2g | service_payment_flutterwave SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp4g | service_payment_flutterwave SA permission service_notification.notification_release | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp50 | service_payment_flutterwave SA permission service_notification.notification_search | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp5g | service_payment_flutterwave SA permission service_notification.notification_send | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp60 | service_payment_flutterwave SA permission service_notification.notification_status_update | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp6g | service_payment_flutterwave SA permission service_notification.notification_status_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp70 | service_payment_flutterwave SA permission service_notification.template_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp7g | service_payment_flutterwave SA permission service_notification.template_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp30 | service_payment_flutterwave SA grant service_payment partition_tree | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp80 | service_payment_flutterwave SA permission service_payment.payment_link_create | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp8g | service_payment_flutterwave SA permission service_payment.payment_receive | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp90 | service_payment_flutterwave SA permission service_payment.payment_release | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp9g | service_payment_flutterwave SA permission service_payment.payment_search | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpa0 | service_payment_flutterwave SA permission service_payment.payment_send | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpag | service_payment_flutterwave SA permission service_payment.payment_status_update | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpb0 | service_payment_flutterwave SA permission service_payment.payment_status_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpbg | service_payment_flutterwave SA permission service_payment.prompt_initiate | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpc0 | service_payment_flutterwave SA permission service_payment.reconcile | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp3g | service_payment_flutterwave SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpcg | service_payment_flutterwave SA permission service_profile.address_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpd0 | service_payment_flutterwave SA permission service_profile.contact_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpdg | service_payment_flutterwave SA permission service_profile.profile_create | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpe0 | service_payment_flutterwave SA permission service_profile.profile_merge | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpeg | service_payment_flutterwave SA permission service_profile.profile_update | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpf0 | service_payment_flutterwave SA permission service_profile.profile_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpfg | service_payment_flutterwave SA permission service_profile.relationship_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpg0 | service_payment_flutterwave SA permission service_profile.relationship_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpgg | service_payment_flutterwave SA permission service_profile.roster_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rph0 | service_payment_flutterwave SA permission service_profile.roster_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rp40 | service_payment_flutterwave SA grant service_tenancy partition_tree | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rphg | service_payment_flutterwave SA permission service_tenancy.access_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpi0 | service_payment_flutterwave SA permission service_tenancy.access_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpig | service_payment_flutterwave SA permission service_tenancy.client_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpj0 | service_payment_flutterwave SA permission service_tenancy.client_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpjg | service_payment_flutterwave SA permission service_tenancy.page_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpk0 | service_payment_flutterwave SA permission service_tenancy.page_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpkg | service_payment_flutterwave SA permission service_tenancy.partition_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpl0 | service_payment_flutterwave SA permission service_tenancy.partition_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rplg | service_payment_flutterwave SA permission service_tenancy.permission_grant | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpm0 | service_payment_flutterwave SA permission service_tenancy.role_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpmg | service_payment_flutterwave SA permission service_tenancy.service_account_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpn0 | service_payment_flutterwave SA permission service_tenancy.service_account_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpng | service_payment_flutterwave SA permission service_tenancy.tenant_manage | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |
| datmso4pf2t98sc6rpo0 | service_payment_flutterwave SA permission service_tenancy.tenant_view | apps/tenancy/migrations/0001/20260929_01_service_payment_flutterwave.sql |

## service_finance SA (2026-10-10)
| xid | purpose | file |
|-----|---------|------|
| db5iu0spf2t14odh5ad0 | service_finance SA recipient https://api.stawi.org/audit | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5adg | service_finance SA recipient https://api.stawi.org/chat-drone | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ae0 | service_finance SA recipient https://api.stawi.org/ledger | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5aeg | service_finance SA recipient https://api.stawi.org/notification | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5af0 | service_finance SA recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5afg | service_finance SA recipient https://api.stawi.org/stawi-settlement | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ag0 | service_finance SA recipient https://api.stawi.org/tenancy | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5agg | service_finance SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5itnspf2tft2pp30f0 | service_finance SA authorization policy | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ah0 | service_finance SA grant service_audit partition_tree | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ai0 | service_finance SA grant service_finance partition_tree | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b7g | service_finance SA grant service_ledger partition_tree | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bcg | service_finance SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5beg | service_finance SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bg0 | service_finance SA grant service_settlement partition_tree | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bh0 | service_finance SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ahg | service_finance SA permission service_audit audit_create | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5aig | service_finance SA permission service_finance bucket_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5aj0 | service_finance SA permission service_finance capability_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ajg | service_finance SA permission service_finance capability_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ak0 | service_finance SA permission service_finance check_run | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5akg | service_finance SA permission service_finance check_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5al0 | service_finance SA permission service_finance contribution_create | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5alg | service_finance SA permission service_finance contribution_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5am0 | service_finance SA permission service_finance country_policy_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5amg | service_finance SA permission service_finance country_policy_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5an0 | service_finance SA permission service_finance dispute_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ang | service_finance SA permission service_finance dispute_open | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ao0 | service_finance SA permission service_finance dispute_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5aog | service_finance SA permission service_finance distribution_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ap0 | service_finance SA permission service_finance distribution_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5apg | service_finance SA permission service_finance escalation_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5aq0 | service_finance SA permission service_finance evidence_export | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5aqg | service_finance SA permission service_finance finance_operate | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ar0 | service_finance SA permission service_finance guarantee_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5arg | service_finance SA permission service_finance intent_authorize | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5as0 | service_finance SA permission service_finance intent_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5asg | service_finance SA permission service_finance ledger_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5at0 | service_finance SA permission service_finance limit_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5atg | service_finance SA permission service_finance limit_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5au0 | service_finance SA permission service_finance loan_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5aug | service_finance SA permission service_finance loan_submit | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5av0 | service_finance SA permission service_finance loan_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5avg | service_finance SA permission service_finance member_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b00 | service_finance SA permission service_finance period_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b0g | service_finance SA permission service_finance plan_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b10 | service_finance SA permission service_finance plan_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b1g | service_finance SA permission service_finance policy_propose | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b20 | service_finance SA permission service_finance policy_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b2g | service_finance SA permission service_finance proposal_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b30 | service_finance SA permission service_finance proposal_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b3g | service_finance SA permission service_finance reconciliation_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b40 | service_finance SA permission service_finance reconciliation_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b4g | service_finance SA permission service_finance repayment_create | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b50 | service_finance SA permission service_finance room_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b5g | service_finance SA permission service_finance room_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b60 | service_finance SA permission service_finance statement_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b6g | service_finance SA permission service_finance transfer_request | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b70 | service_finance SA permission service_finance vote_cast | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b80 | service_finance SA permission service_ledger account_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b8g | service_finance SA permission service_ledger account_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b90 | service_finance SA permission service_ledger book_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5b9g | service_finance SA permission service_ledger book_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5ba0 | service_finance SA permission service_ledger ledger_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bag | service_finance SA permission service_ledger ledger_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bb0 | service_finance SA permission service_ledger report_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bbg | service_finance SA permission service_ledger transaction_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bc0 | service_finance SA permission service_ledger transaction_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bd0 | service_finance SA permission service_notification notification_send | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bdg | service_finance SA permission service_notification template_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5be0 | service_finance SA permission service_notification template_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bf0 | service_finance SA permission service_profile account_resolve | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bfg | service_finance SA permission service_profile profile_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bgg | service_finance SA permission service_settlement account_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bhg | service_finance SA permission service_trustage event_ingest | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5bi0 | service_finance SA permission service_trustage workflow_manage | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |
| db5iu0spf2t14odh5big | service_finance SA permission service_trustage workflow_view | apps/tenancy/migrations/0001/20261010_01_service_finance.sql |

## service_settlement SA (2026-10-10)
| xid | purpose | file |
|-----|---------|------|
| db5iu1kpf2t17kq31rd0 | service_settlement SA recipient https://api.stawi.org/audit | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rdg | service_settlement SA recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31reg | service_settlement SA recipient https://api.stawi.org/tenancy | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rf0 | service_settlement SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5kaq6u32d61l578m30 | service_settlement SA recipient https://api.stawi.org/stawi-finance | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu14pf2t15n40lj3g | service_settlement SA authorization policy | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rfg | service_settlement SA grant service_audit partition_tree | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rgg | service_settlement SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31ri0 | service_settlement SA grant service_settlement partition_tree | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rn0 | service_settlement SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rg0 | service_settlement SA permission service_audit audit_create | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rh0 | service_settlement SA permission service_profile account_resolve | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rhg | service_settlement SA permission service_profile profile_view | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rig | service_settlement SA permission service_settlement account_manage | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rj0 | service_settlement SA permission service_settlement account_view | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rjg | service_settlement SA permission service_settlement anchor_view | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rk0 | service_settlement SA permission service_settlement intent_submit | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rkg | service_settlement SA permission service_settlement intent_view | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rl0 | service_settlement SA permission service_settlement observation_view | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rlg | service_settlement SA permission service_settlement process_execute | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rm0 | service_settlement SA permission service_settlement room_manage | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rmg | service_settlement SA permission service_settlement room_view | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |
| db5iu1kpf2t17kq31rng | service_settlement SA permission service_trustage event_ingest | apps/tenancy/migrations/0001/20261010_02_service_settlement.sql |

## trustage → Stawi finance/settlement (2026-10-10)
| xid | purpose | file |
|-----|---------|------|
| db5iu7cpf2t21sa27qdg | trustage SA recipient https://api.stawi.org/stawi-finance | apps/tenancy/migrations/0001/20261010_03_trustage_stawi.sql |
| db5iu7cpf2t21sa27qe0 | trustage SA recipient https://api.stawi.org/stawi-settlement | apps/tenancy/migrations/0001/20261010_03_trustage_stawi.sql |
| db5iu7cpf2t21sa27qeg | trustage SA grant service_finance partition_tree | apps/tenancy/migrations/0001/20261010_03_trustage_stawi.sql |
| db5iu7cpf2t21sa27qfg | trustage SA grant service_settlement partition_tree | apps/tenancy/migrations/0001/20261010_03_trustage_stawi.sql |
| db5iu7cpf2t21sa27qf0 | trustage SA permission service_finance workflow_execute | apps/tenancy/migrations/0001/20261010_03_trustage_stawi.sql |
| db5iu7cpf2t21sa27qg0 | trustage SA permission service_settlement process_execute | apps/tenancy/migrations/0001/20261010_03_trustage_stawi.sql |

## service_chat_drone → Stawi rooms (2026-10-10)
| xid | purpose | file |
|-----|---------|------|
| db5iu7cpf2t21sa27qgg | service_chat_drone SA recipient https://api.stawi.org/stawi-settlement | apps/tenancy/migrations/0001/20261010_04_chat_drone_stawi_rooms.sql |
| db5iu7cpf2t21sa27qhg | service_chat_drone SA grant service_settlement partition_tree | apps/tenancy/migrations/0001/20261010_04_chat_drone_stawi_rooms.sql |
| db5iu7cpf2t21sa27qh0 | service_chat_drone SA permission service_profile account_resolve | apps/tenancy/migrations/0001/20261010_04_chat_drone_stawi_rooms.sql |
| db5iu7cpf2t21sa27qi0 | service_chat_drone SA permission service_settlement room_manage | apps/tenancy/migrations/0001/20261010_04_chat_drone_stawi_rooms.sql |
| db5iu7cpf2t225dtlbsg | service_chat_drone SA permission service_settlement room_view | apps/tenancy/migrations/0001/20261010_04_chat_drone_stawi_rooms.sql |
| d94lkmcpf2t39vdkp050 | service_chat_drone SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261010_04_chat_drone_stawi_rooms.sql |
| d94lkmcpf2t39vdkp0d0 | service_chat_drone SA grant service_profile (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261010_04_chat_drone_stawi_rooms.sql |

## Stawi chat app → settlement/finance audiences (2026-10-11)
| xid | purpose | file |
|-----|---------|------|
| db5koukpf2t892ghj1ug | Stawi chat app (prod) recipient https://api.stawi.org/stawi-settlement | apps/tenancy/migrations/0001/20261011_01_chat_app_stawi_audiences.sql |
| db5koukpf2t892ghj1v0 | Stawi chat app (prod) recipient https://api.stawi.org/stawi-finance | apps/tenancy/migrations/0001/20261011_01_chat_app_stawi_audiences.sql |
| db5koukpf2t892ghj1vg | Stawi chat app (dev) recipient https://api.stawi.org/stawi-settlement | apps/tenancy/migrations/0001/20261011_01_chat_app_stawi_audiences.sql |
| db5koukpf2t892ghj200 | Stawi chat app (dev) recipient https://api.stawi.org/stawi-finance | apps/tenancy/migrations/0001/20261011_01_chat_app_stawi_audiences.sql |
| dchh78spf2t2eitsng10 | Stawi chat app (prod) recipient https://api.stawi.org/chat-drone | apps/tenancy/migrations/0001/20261217_01_chat_app_chat_audience.sql |
| dchh78spf2t2etjg46q0 | Stawi chat app (dev) recipient https://api.stawi.org/chat-drone | apps/tenancy/migrations/0001/20261217_01_chat_app_chat_audience.sql |

## service_settlement → genesis session proof verify (2026-10-11)
| xid | purpose | file |
|-----|---------|------|
| db5li0kpf2t2i2o15i5g | service_settlement SA grant service_authentication partition_tree | apps/tenancy/migrations/0001/20261011_02_settlement_genesis_verify.sql |
| db5li0kpf2t2i2o15i60 | service_settlement SA permission service_authentication auth_genesis_verify | apps/tenancy/migrations/0001/20261011_02_settlement_genesis_verify.sql |
| db5iu14pf2t15n40lj3g | service_settlement SA authorization policy (reference) | apps/tenancy/migrations/0001/20261011_02_settlement_genesis_verify.sql |

## service_chat namespace owner + Stawi finance/settlement grants (2026-10-11)
| xid | purpose | file |
|-----|---------|------|
| c2f4j7au6s7f91uqnpeg | chat drone SA renamed service_chat_drone → service_chat (reference) | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5luv4pf2t0o1dkvss0 | service_finance SA grant service_chat partition_tree | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5luv4pf2t0o1dkvssg | service_finance SA permission service_chat event_send | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5luv4pf2t0o1dkvst0 | service_finance SA permission service_chat stawi_card_post | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5luv4pf2t0o1dkvstg | service_settlement SA grant service_finance partition_tree | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5luv4pf2t0o1dkvsu0 | service_settlement SA permission service_finance genesis_policy_view | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5mcvkpf2t12shm7gug | service_settlement SA recipient https://api.stawi.org/authentication | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5iu14pf2t15n40lj2g | service_settlement client (reference) | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5itnspf2tft2pp30f0 | service_finance SA authorization policy (reference) | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |
| db5iu14pf2t15n40lj3g | service_settlement SA authorization policy (reference) | apps/tenancy/migrations/0001/20261011_03_chat_namespace_stawi_grants.sql |

## Stawi loan book grants: finance → chat rooms, finance/chat → settlement (2026-10-15)
| xid | purpose | file |
|-----|---------|------|
| db8ag34pf2t6oeanubb0 | service_finance SA permission service_chat stawi_room_resolve | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db8ag34pf2t6oeanubbg | service_finance SA permission service_chat room_create | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db8ag34pf2t6oeanubc0 | service_finance SA permission service_chat room_view | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db8ag34pf2t6oeanubcg | service_finance SA permission service_chat subscription_view | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db8ag34pf2t6oeanubd0 | service_finance SA permission service_settlement room_view | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db8ag34pf2t6oeanubdg | service_chat SA permission service_settlement profile_account_view | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db5luv4pf2t0o1dkvss0 | service_finance SA grant service_chat (reference) | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db5iu0spf2t14odh5bg0 | service_finance SA grant service_settlement (reference) | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| db5iu7cpf2t21sa27qhg | service_chat SA grant service_settlement (reference) | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| d94lkmcpf2t39vdkp050 | service_chat SA authorization policy (reference) | apps/tenancy/migrations/0001/20261015_01_stawi_loan_book_grants.sql |
| dau0j24pf2t3vfe1ohpg | service_commerce client audience https://api.stawi.org/settings | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dau0j24pf2t3vfe1ohq0 | service_commerce client audience https://api.stawi.org/devices | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dau0j24pf2t3vfe1ohqg | service_commerce SA grant service_setting partition_tree | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dau0j24pf2t3vfe1ohr0 | service_commerce SA grant service_device partition_tree | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dau0j24pf2t3vfe1ohrg | service_commerce SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dau0j24pf2t3vfe1ohs0 | service_commerce SA permission service_setting.setting_view | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dau0j24pf2t3vfe1ohsg | service_commerce SA permission service_device.device_view | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dau0j24pf2t3vfe1oht0 | service_commerce SA permission service_profile.profile_view | apps/tenancy/migrations/0001/20261019_02_service_commerce_currency_sources.sql |
| dbas5dcpf2t4oekfdkgg | service_procurement client audience https://api.stawi.org/manufacturing | apps/tenancy/migrations/0001/20261019_01_service_procurement_manufacturing.sql |
| dbas5dcpf2t4oekfdkh0 | service_procurement SA grant service_manufacturing partition_tree | apps/tenancy/migrations/0001/20261019_01_service_procurement_manufacturing.sql |
| dbas5dcpf2t4oekfdkhg | service_procurement SA permission service_manufacturing.plan_view | apps/tenancy/migrations/0001/20261019_01_service_procurement_manufacturing.sql |

## Fintech peer audiences + grants for service-fintech v1.96.3x (2026-10-24)
| xid | purpose | file |
|-----|---------|------|
| dbe6k5g1j4o4jru4et6g | service_loans SA recipient https://api.stawi.org/limits | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4et70 | service_loans SA grant service_limits partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4et7g | service_loans SA permission service_limits limits_use | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4et80 | service_limits SA recipient https://api.stawi.org/audit | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4et8g | service_limits SA recipient https://api.stawi.org/identity | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4et90 | service_limits SA grant service_field partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4et9g | service_limits SA permission service_field client_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4eta0 | service_limits SA grant service_identity partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etag | service_limits SA permission service_identity investor_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etb0 | service_limits SA grant service_audit partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etbg | service_limits SA permission service_audit audit_create | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etc0 | service_limits SA permission service_audit audit_verify | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etcg | service_limits SA permission service_audit audit_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etd0 | service_operations SA recipient https://api.stawi.org/limits | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etdg | service_operations SA recipient https://api.stawi.org/loans | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4ete0 | service_operations SA grant service_limits partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4eteg | service_operations SA permission service_limits limits_use | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etf0 | service_operations SA grant service_loans partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etfg | service_operations SA permission service_loans repayment_manage | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etg0 | service_savings SA recipient https://api.stawi.org/limits | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etgg | service_savings SA grant service_limits partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4eth0 | service_savings SA permission service_limits limits_use | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4ethg | service_funding SA recipient https://api.stawi.org/limits | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4eti0 | service_funding SA recipient https://api.stawi.org/savings | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etig | service_funding SA grant service_limits partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etj0 | service_funding SA permission service_limits limits_use | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etjg | service_funding SA grant service_savings partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etk0 | service_funding SA permission service_savings savings_account_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etkg | service_funding SA permission service_savings savings_balance_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etl0 | service_seed SA recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etlg | service_seed SA recipient https://api.stawi.org/audit | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etm0 | service_seed SA grant service_audit partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etmg | service_seed SA permission service_audit audit_create | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etn0 | service_seed SA permission service_audit audit_verify | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etng | service_seed SA permission service_audit audit_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4eto0 | service_seed SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etog | service_seed SA permission service_profile profile_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etp0 | service_stawi SA recipient https://api.stawi.org/limits | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etpg | service_stawi SA recipient https://api.stawi.org/audit | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etq0 | service_stawi SA grant service_limits partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etqg | service_stawi SA permission service_limits limits_use | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etr0 | service_stawi SA grant service_audit partition_tree | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etrg | service_stawi SA permission service_audit audit_create | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4ets0 | service_stawi SA permission service_audit audit_verify | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbe6k5g1j4o4jru4etsg | service_stawi SA permission service_audit audit_view | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| d94lkmcpf2t39vdkp420 | service_loans SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| d94lkmkpf2t39vdkpmb0 | service_limits SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| d94lkmcpf2t39vdkp8i0 | service_operations SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| d94lkmcpf2t39vdkp7f0 | service_savings SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| d94lkmcpf2t39vdkp5f0 | service_funding SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| d94lkmcpf2t39vdkpa4g | service_seed SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| d94lkmcpf2t39vdkpbk0 | service_stawi SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261024_01_fintech_peer_audiences_grants.sql |
| dbeaj5cpf2t36jctmpqg | service_operations SA permission service_loans loan_view | apps/tenancy/migrations/0001/20261024_02_fintech_operations_loan_view.sql |
| dbef8dspf2te3pa5p98g | service_loans SA recipient https://api.stawi.org/seed | apps/tenancy/migrations/0001/20261024_03_fintech_loans_seed_paid_off.sql |
| dbef8dspf2te3pa5p990 | service_loans SA grant service_seed partition_tree | apps/tenancy/migrations/0001/20261024_03_fintech_loans_seed_paid_off.sql |
| dbef8dspf2te3pa5p99g | service_loans SA permission service_seed seed_loan_paid_off_notify | apps/tenancy/migrations/0001/20261024_03_fintech_loans_seed_paid_off.sql |
| dbev6g4pf2t62071u7eg | service_loans SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261025_01_fintech_loans_trustage_jobs.sql |
| dbev6g4pf2t62071u7f0 | service_loans SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261025_01_fintech_loans_trustage_jobs.sql |
| dbev6g4pf2t62071u7fg | service_loans SA permission service_trustage workflow_manage | apps/tenancy/migrations/0001/20261025_01_fintech_loans_trustage_jobs.sql |
| dbev6g4pf2t62071u7g0 | service_loans SA permission service_trustage workflow_view | apps/tenancy/migrations/0001/20261025_01_fintech_loans_trustage_jobs.sql |
| dbev6g4pf2t62071u7gg | trustage SA recipient https://api.stawi.org/loans | apps/tenancy/migrations/0001/20261025_01_fintech_loans_trustage_jobs.sql |
| dbev6g4pf2t62071u7h0 | trustage SA grant service_loans partition_tree | apps/tenancy/migrations/0001/20261025_01_fintech_loans_trustage_jobs.sql |
| dbev6g4pf2t62071u7hg | trustage SA permission service_loans loan_job_run | apps/tenancy/migrations/0001/20261025_01_fintech_loans_trustage_jobs.sql |

## service_notification_ussd SA and seed USSD grants (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbfc76kpf2t8meirgt70 | service_notification_ussd SA audience https://api.stawi.org/notification | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc76kpf2t8meirgt7g | service_notification_ussd SA audience https://api.stawi.org/profile | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc76cpf2t8llgjlgqg | service_notification_ussd SA authorization policy | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc76kpf2t8meirgt80 | service_notification_ussd SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc76kpf2t8meirgt8g | service_notification_ussd SA permit notification_send | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc76kpf2t8meirgt90 | service_notification_ussd SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc76kpf2t8meirgt9g | service_notification_ussd SA permit profile_view | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc91cpf2tb4t2sfa1g | service_seed SA audience https://api.stawi.org/ussd | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfc91cpf2tb4t2sfa20 | service_seed SA permit contact_manage on service_profile | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfcjespf2tf7ot651n0 | service_seed SA audience https://api.stawi.org/notification | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfcjespf2tf7ot651ng | service_seed SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfcjespf2tf7ot651o0 | service_seed SA permit notification_send | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfctccpf2t3vvghmsb0 | service_notification_ussd SA audience https://api.stawi.org/seed | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfctccpf2t3vvghmsbg | service_notification_ussd SA grant service_seed partition_tree | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |
| dbfctccpf2t3vvghmsc0 | service_notification_ussd SA permit seed_ussd_state | apps/tenancy/migrations/0001/20261026_service_notification_ussd.sql |

## service_operations savings deposits (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbff1gcpf2tat6q49fqg | service_operations SA audience https://api.stawi.org/savings | apps/tenancy/migrations/0001/20261026_02_fintech_operations_savings_deposits.sql |
| dbff1gcpf2tatgbhhqv0 | service_operations SA grant service_savings partition_tree | apps/tenancy/migrations/0001/20261026_02_fintech_operations_savings_deposits.sql |
| dbff1gcpf2tatpv26bug | service_operations SA permit savings_account_view | apps/tenancy/migrations/0001/20261026_02_fintech_operations_savings_deposits.sql |
| dbff1gkpf2tau33alsr0 | service_operations SA permit deposit_manage | apps/tenancy/migrations/0001/20261026_02_fintech_operations_savings_deposits.sql |

## service_operations settle schedule (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbffi8kpf2t5nupkb8m0 | service_operations SA audience https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261026_03_fintech_operations_trustage_jobs.sql |
| dbffi8kpf2t5o80eflug | service_operations SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261026_03_fintech_operations_trustage_jobs.sql |
| dbffi8spf2t5oh3oceng | service_operations SA permit workflow_manage | apps/tenancy/migrations/0001/20261026_03_fintech_operations_trustage_jobs.sql |
| dbffi8spf2t5oq8rfprg | service_operations SA permit workflow_view | apps/tenancy/migrations/0001/20261026_03_fintech_operations_trustage_jobs.sql |
| dbffi8spf2t5p3hqo4jg | trustage SA audience https://api.stawi.org/operations | apps/tenancy/migrations/0001/20261026_03_fintech_operations_trustage_jobs.sql |
| dbffi8spf2t5pceoscp0 | trustage SA grant service_operations partition_tree | apps/tenancy/migrations/0001/20261026_03_fintech_operations_trustage_jobs.sql |
| dbffi8spf2t5pra4ner0 | trustage SA permit operations_job_run | apps/tenancy/migrations/0001/20261026_03_fintech_operations_trustage_jobs.sql |

## service_loans collection prompts (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbffmjspf2tcuu2nqo30 | service_loans SA audience https://api.stawi.org/payment | apps/tenancy/migrations/0001/20261026_04_fintech_loans_collection_prompts.sql |
| dbffmjspf2tcv7bpnj00 | service_loans SA grant service_payment partition_tree | apps/tenancy/migrations/0001/20261026_04_fintech_loans_collection_prompts.sql |
| dbffmjspf2tcvh5g31gg | service_loans SA permit prompt_initiate | apps/tenancy/migrations/0001/20261026_04_fintech_loans_collection_prompts.sql |

## service_limits expiry schedules (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbfg9uspf2t1birgm9kg | service_limits SA audience https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261026_05_fintech_limits_trustage_jobs.sql |
| dbfg9uspf2t1bsekodb0 | service_limits SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261026_05_fintech_limits_trustage_jobs.sql |
| dbfg9uspf2t1c5njths0 | service_limits SA permit workflow_manage | apps/tenancy/migrations/0001/20261026_05_fintech_limits_trustage_jobs.sql |
| dbfg9uspf2t1cfbbhpr0 | service_limits SA permit workflow_view | apps/tenancy/migrations/0001/20261026_05_fintech_limits_trustage_jobs.sql |
| dbfg9uspf2t1coq6il30 | trustage SA audience https://api.stawi.org/limits | apps/tenancy/migrations/0001/20261026_05_fintech_limits_trustage_jobs.sql |
| dbfg9uspf2t1d26tdqr0 | trustage SA grant service_limits partition_tree | apps/tenancy/migrations/0001/20261026_05_fintech_limits_trustage_jobs.sql |
| dbfg9uspf2t1db0bke8g | trustage SA permit limits_job_run | apps/tenancy/migrations/0001/20261026_05_fintech_limits_trustage_jobs.sql |

## service_operations investor deposits (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbfhisspf2t77qnlnff0 | service_operations SA audience https://api.stawi.org/funding | apps/tenancy/migrations/0001/20261026_06_fintech_operations_investor_deposits.sql |
| dbfhisspf2t783h0vc00 | service_operations SA grant service_funding partition_tree | apps/tenancy/migrations/0001/20261026_06_fintech_operations_investor_deposits.sql |
| dbfhisspf2t78d60q9g0 | service_operations SA permit investor_account_view | apps/tenancy/migrations/0001/20261026_06_fintech_operations_investor_deposits.sql |
| dbfhisspf2t78mc48e00 | service_operations SA permit investor_account_manage | apps/tenancy/migrations/0001/20261026_06_fintech_operations_investor_deposits.sql |

## service_identity KYC documents (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbfldecpf2t9sfi4kpmg | service_identity SA audience https://api.stawi.org/files | apps/tenancy/migrations/0001/20261026_07_fintech_identity_kyc_documents.sql |
| dbfldecpf2t9st1hd6tg | service_identity SA grant service_file partition_tree | apps/tenancy/migrations/0001/20261026_07_fintech_identity_kyc_documents.sql |
| dbfldecpf2t9t68kf1ng | service_identity SA permit content_upload | apps/tenancy/migrations/0001/20261026_07_fintech_identity_kyc_documents.sql |
| dbflddkpf2t9riqen5rg | service_identity SA permit content_view | apps/tenancy/migrations/0001/20261026_07_fintech_identity_kyc_documents.sql |
| d94lkmcpf2t39vdkp3eg | service_identity SA authorization policy (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261026_07_fintech_identity_kyc_documents.sql |

## fintech payout outcomes and savings jobs (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbfmdg4pf2t0lej3em80 | service_operations SA permit payout_outcome_apply (service_loans) | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdg4pf2t0lntssre0 | service_operations SA permit payout_outcome_apply (service_savings) | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdg4pf2t0m1d5ojs0 | service_operations SA permit payout_outcome_apply (service_funding) | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdgcpf2t0mat1o3e0 | service_savings SA audience https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdgcpf2t0mkdd3nt0 | service_savings SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdgcpf2t0mthrbsug | service_savings SA permit workflow_manage | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdgcpf2t0n6qlfu3g | service_savings SA permit workflow_view | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdgcpf2t0ngaff920 | trustage SA audience https://api.stawi.org/savings | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdgcpf2t0npt78r6g | trustage SA grant service_savings partition_tree | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |
| dbfmdgcpf2t0o32c1eqg | trustage SA permit savings_job_run | apps/tenancy/migrations/0001/20261026_08_fintech_payout_outcomes_savings_jobs.sql |

## fintech stawi group obligations (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbfqh0kpf2t117mdcoe0 | service_stawi SA permit group_obligation_manage (service_operations) | apps/tenancy/migrations/0001/20261026_10_fintech_stawi_group_obligations.sql |
| d94lkmcpf2t39vdkpd10 | service_stawi SA grant service_operations (auth contract seed) (reference) | apps/tenancy/migrations/0001/20261026_10_fintech_stawi_group_obligations.sql |

## fintech stawi jobs (2026-10-26)
| xid | purpose | file |
|-----|---------|------|
| dbfriuspf2t6d9r5297g | trustage SA audience https://api.stawi.org/stawi | apps/tenancy/migrations/0001/20261026_11_fintech_stawi_jobs.sql |
| dbfriuspf2t6djgk4mkg | trustage SA grant service_stawi partition_tree | apps/tenancy/migrations/0001/20261026_11_fintech_stawi_jobs.sql |
| dbfriuspf2t6dsi4tcu0 | trustage SA permit stawi_job_run | apps/tenancy/migrations/0001/20261026_11_fintech_stawi_jobs.sql |

## commerce and procurement peers (2026-10-29)
| xid | purpose | file |
|-----|---------|------|
| dbhph2cpf2t1iig5ksf0 | service_commerce SA audience https://api.stawi.org/payment | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksfg | service_commerce SA grant service_payment partition_tree | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksg0 | service_commerce SA permit payment_send | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksgg | service_commerce SA permit payment_status_view | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksh0 | service_commerce SA permit payment_search | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5kshg | service_commerce SA permit profile_create (service_profile) | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksi0 | service_procurement SA audience https://api.stawi.org/commerce | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksig | service_procurement SA audience https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksj0 | service_procurement SA grant service_commerce partition_tree | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksjg | service_procurement SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksk0 | service_procurement SA permit stock_receive | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5kskg | service_procurement SA permit workflow_manage | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksl0 | service_procurement SA permit workflow_view | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5kslg | service_procurement SA permit inventory_manage (service_manufacturing) | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksm0 | trustage SA audience https://api.stawi.org/procurement | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksmg | trustage SA grant service_procurement partition_tree | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dbhph2cpf2t1iig5ksn0 | trustage SA permit goods_receipt_deliver | apps/tenancy/migrations/0001/20261029_01_commerce_procurement_peers.sql |
| dc1ekqjfukklf995qpe0 | Stawi Opportunities Web (prod) audience https://api.stawi.org/opportunities | apps/tenancy/migrations/0001/20261122_01_opportunities_spa_api_audience.sql |
| dc1ekqjfukklf995qpeg | Stawi Opportunities Development audience https://api.stawi.org/opportunities | apps/tenancy/migrations/0001/20261122_01_opportunities_spa_api_audience.sql |
| dc5cf8bfukkv1p615240 | operations_formstore SA /files audience | apps/tenancy/migrations/0001/20261128_02_formstore_files_upload.sql |
| dc5cf8bfukkv1p61524g | operations_formstore SA grant service_file partition_tree | apps/tenancy/migrations/0001/20261128_02_formstore_files_upload.sql |
| dc5cf8bfukkv1p615250 | operations_formstore SA permit content_upload | apps/tenancy/migrations/0001/20261128_02_formstore_files_upload.sql |

## service_ats Stawi CV Hire workspaces (2026-11-29)
| xid | purpose | file |
|-----|---------|------|
| dc6fbhjfukkp5dr673hg | Stawi CV Hire container partition (tenant d7gi6lkpf2t67dlsqre0, no parent) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6fbhjfukkp5dr673i0 | service_ats SA grant service_tenancy partition_descendants @ Stawi CV Hire | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6fbhjfukkp5dr673ig | service_ats SA permit partition_manage | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6fbhjfukkp5dr673j0 | service_ats SA grant service_profile partition_only @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6fbhjfukkp5dr673jg | service_ats SA permit profile_view | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6fbhjfukkp5dr673k0 | service_ats SA grant service_notification partition_only @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6fbhjfukkp5dr673kg | service_ats SA permit notification_send | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6fbhjfukkp5dr673l0 | service_ats SA permit template_view | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu491g | Stawi CV Hire container partition, dev (tenant d7gi6lkpf2t67dlsqrh0, no parent) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4920 | service_ats SA grant service_tenancy partition_descendants @ dev Stawi CV Hire | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu492g | service_ats SA grant service_calendar partition_descendants @ dev Stawi CV Hire | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4930 | service_ats SA grant service_notification partition_descendants @ dev Stawi CV Hire | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu493g | service_ats SA grant service_notification partition_only @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4940 | service_ats SA grant service_profile partition_only @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu494g | service_ats SA permit partition_manage (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4950 | service_ats SA permit calendar_resource_view (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu495g | service_ats SA permit calendar_resource_manage (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4960 | service_ats SA permit calendar_availability_manage (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu496g | service_ats SA permit calendar_slot_view (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4970 | service_ats SA permit calendar_booking_view (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu497g | service_ats SA permit calendar_booking_manage (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4980 | service_ats SA permit notification_send (dev container descendants) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu498g | service_ats SA permit template_view (dev container descendants) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu4990 | service_ats SA permit notification_send (dev user partition) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu499g | service_ats SA permit template_view (dev user partition) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6g9mbfukksmegu49a0 | service_ats SA permit profile_view (dev) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbug8g | service_ats SA grant service_calendar partition_descendants @ Stawi CV Hire | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbug90 | service_ats SA grant service_notification partition_descendants @ Stawi CV Hire | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbug9g | service_ats SA permit calendar_resource_view | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbuga0 | service_ats SA permit calendar_resource_manage | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbugag | service_ats SA permit calendar_availability_manage | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbugb0 | service_ats SA permit calendar_slot_view | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbugbg | service_ats SA permit calendar_booking_view | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbugc0 | service_ats SA permit calendar_booking_manage | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbugcg | service_ats SA permit notification_send (container descendants) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |
| dc6gif3fukkkn6tbugd0 | service_ats SA permit template_view (container descendants) | apps/tenancy/migrations/0001/20261129_04_service_ats_workspace_partitions.sql |

## service_opportunities namespace (2026-11-30)
| xid | purpose | file |
|-----|---------|------|
| dc6s8obfukklvq595lf0 | service_namespaces row service_opportunities (crawl_operate; owner, admin), owner SA opportunities_api | apps/tenancy/migrations/0001/20261130_02_service_opportunities_namespace.sql |

## service_payment_fincra integration SA (2026-11-29)
| xid | purpose | file |
|-----|---------|------|
| dc689rjfukkntmrkk3c0 | service_payment_fincra SA authorization policy | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbr0 | service_payment_fincra SA recipient https://api.stawi.org/payment | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbrg | service_payment_fincra SA recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbs0 | service_payment_fincra SA recipient https://api.stawi.org/settings | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbsg | service_payment_fincra SA grant service_payment partition_tree | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbt0 | service_payment_fincra SA permission service_payment.payment_status_update | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbu0 | service_payment_fincra SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbug | service_payment_fincra SA permission service_profile.profile_view | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbv0 | service_payment_fincra SA grant service_setting partition_tree | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |
| dc689rrfukknv8u4dbvg | service_payment_fincra SA permission service_setting.setting_view | apps/tenancy/migrations/0001/20261130_03_service_payment_fincra.sql |

## Billing subscription grants: service-billing → checkout/trustage, opportunities-matching → billing (2026-12-04)
| xid | purpose | file |
|-----|---------|------|
| dc8or5jfukku0goj51c0 | service_billing SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51cg | service_billing SA grant service_checkout partition_tree | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51d0 | service_billing SA permission service_checkout.checkout_session_create | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51dg | service_billing SA permission service_checkout.checkout_session_view | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51e0 | service_billing SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51eg | service_billing SA permission service_trustage.workflow_manage | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51f0 | service_billing SA permission service_trustage.workflow_view | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51fg | opportunities_matching SA recipient https://api.stawi.org/billing | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51g0 | opportunities_matching SA grant service_billing partition_tree | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51gg | opportunities_matching SA permission service_billing.subscription_manage | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51h0 | opportunities_matching SA permission service_billing.subscription_view | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51hg | opportunities_matching SA permission service_billing.payment_collect | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51i0 | opportunities_matching SA permission service_billing.catalog_view | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51ig | opportunities_matching SA permission service_billing.catalog_manage | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51j0 | opportunities_matching SA permission service_billing.plan_manage | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51jg | opportunities_matching SA permission service_billing.component_manage | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |
| dc8or5jfukku0goj51k0 | opportunities_matching SA permission service_billing.tier_manage | apps/tenancy/migrations/0001/20261204_01_billing_subscription_grants.sql |

## opportunities-matching billing catalog anchored on the Stawi CV partition (2026-12-04)
| xid | purpose | file |
|-----|---------|------|
| dc8pq23fukku1jhpisk0 | opportunities_matching SA grant service_billing partition_only @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpiskg | opportunities_matching SA grant service_billing partition_only @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpisl0 | opportunities_matching SA permission service_billing.catalog_manage @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpislg | opportunities_matching SA permission service_billing.plan_manage @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpism0 | opportunities_matching SA permission service_billing.component_manage @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpismg | opportunities_matching SA permission service_billing.tier_manage @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpisn0 | opportunities_matching SA permission service_billing.catalog_manage @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpisng | opportunities_matching SA permission service_billing.plan_manage @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpiso0 | opportunities_matching SA permission service_billing.component_manage @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |
| dc8pq23fukku1jhpisog | opportunities_matching SA permission service_billing.tier_manage @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_02_matching_billing_catalog_anchor.sql |

## Trustage token audience for service-billing (2026-12-04)
| xid | purpose | file |
|-----|---------|------|
| dc8q56rfukkr88foam40 | trustage client recipient https://api.stawi.org/billing | apps/tenancy/migrations/0001/20261204_04_trustage_billing_audience.sql |

## service_payment_paysafe integration SA (2026-12-04)
| xid | purpose | file |
|-----|---------|------|
| dc8pksrfukkkrchk8kig | service_payment_paysafe SA authorization policy | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc8pksrfukkkrchk8kj0 | service_payment_paysafe SA recipient https://api.stawi.org/payment | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc8pksrfukkkrchk8kjg | service_payment_paysafe SA recipient https://api.stawi.org/settings | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc8pksrfukkkrchk8kk0 | service_payment_paysafe SA grant service_payment partition_tree | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc8pksrfukkkrchk8kkg | service_payment_paysafe SA permission service_payment.payment_status_update | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc8pksrfukkkrchk8kl0 | service_payment_paysafe SA permission service_payment.payment_status_view | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc8pksrfukkkrchk8klg | service_payment_paysafe SA grant service_setting partition_tree | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |
| dc8pksrfukkkrchk8km0 | service_payment_paysafe SA permission service_setting.setting_view | apps/tenancy/migrations/0001/20261204_05_service_payment_paysafe.sql |

## Billing invoices and documents grants: ATS/matching invoices, checkout contacts, billing delivery (2026-12-04)
| xid | purpose | file |
|-----|---------|------|
| dc8vobrfukktjf3deq30 | service_ats SA recipient https://api.stawi.org/billing | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq3g | service_billing SA recipient https://api.stawi.org/notification | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq40 | service_ats SA grant service_billing partition_only @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq4g | service_ats SA grant service_billing partition_only @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq50 | service_checkout SA grant service_tenancy partition_tree | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq5g | service_billing SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq60 | service_billing SA grant service_notification partition_only (home) | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq6g | service_billing SA grant service_tenancy partition_tree | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq70 | service_ats SA permission service_billing.invoice_manage @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq7g | service_ats SA permission service_billing.payment_collect @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq80 | service_ats SA permission service_billing.invoice_manage @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq8g | service_ats SA permission service_billing.payment_collect @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq90 | opportunities_matching SA permission service_billing.invoice_manage @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deq9g | opportunities_matching SA permission service_billing.invoice_view @ d7gi6lkpf2t67dlsqreg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deqa0 | opportunities_matching SA permission service_billing.invoice_manage @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deqag | opportunities_matching SA permission service_billing.invoice_view @ d7gi6lkpf2t67dlsqrhg | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deqb0 | service_checkout SA permission service_profile.contact_manage | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deqbg | service_checkout SA permission service_tenancy.partition_view | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deqc0 | service_billing SA permission service_notification.notification_send | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deqcg | service_billing SA permission service_notification.template_manage (home partition only) | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| dc8vobrfukktjf3deqd0 | service_billing SA permission service_tenancy.partition_view | apps/tenancy/migrations/0001/20261204_06_billing_invoices_documents_grants.sql |
| d75qclkpf2t1uum8ijag | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| d75qclkpf2t1uum8ijb0 | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| d75qclkpf2t1uum8ijd0 | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| d75qclkpf2t1uum8ijeg | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| d75qclkpf2t1uum8ijhg | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| d75qclkpf2t1uum8iji0 | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| d75qclkpf2t1uum8ijig | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| d75qclkpf2t1uum8ijj0 | platform bot profile binding (root tenant) | apps/tenancy/migrations/0001/20261129_02_platform_bot_profile_bindings.sql |
| dc67t6rfukkr4fkdu4a0 | service-ats recipient https://api.stawi.org/matching | apps/tenancy/migrations/0001/20261129_03_service_ats_notification.sql |
| dc67t6rfukkr4fkdu4ag | service_ats SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20261129_03_service_ats_notification.sql |
| dc67t6rfukkr4fkdu4b0 | service_ats SA permission service_notification.notification_send | apps/tenancy/migrations/0001/20261129_03_service_ats_notification.sql |
| dc67t6rfukkr4fkdu4bg | service_ats SA permission service_notification.template_view | apps/tenancy/migrations/0001/20261129_03_service_ats_notification.sql |
| dc91jpjfukklqucr77ag | service_payment SA permission service_ledger.transaction_view | apps/tenancy/migrations/0001/20261204_08_payment_ledger_read_grants.sql |
| dc91jpjfukklqucr77b0 | service_payment SA permission service_ledger.report_view | apps/tenancy/migrations/0001/20261204_08_payment_ledger_read_grants.sql |
| dc95m2jfukkhtaunfp9g | service_billing SA permission service_checkout.checkout_session_cancel | apps/tenancy/migrations/0001/20261204_09_billing_checkout_session_cancel.sql |

## stawi_dev_billing_sandbox TEST SA: sandbox billing e2e on stawi.dev (2026-12-04)
| xid | purpose | file |
|-----|---------|------|
| dc90q2bfukkn4jaqk0r0 | stawi_dev_billing_sandbox SA authorization policy | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfm0 | stawi_dev_billing_sandbox SA recipient https://api.stawi.org/billing | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfmg | stawi_dev_billing_sandbox SA recipient https://api.stawi.org/checkout | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfn0 | stawi_dev_billing_sandbox SA grant service_billing partition_only @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfsg | stawi_dev_billing_sandbox SA grant service_checkout partition_only @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfng | stawi_dev_billing_sandbox SA permission service_billing.catalog_manage @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfo0 | stawi_dev_billing_sandbox SA permission service_billing.catalog_view @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfog | stawi_dev_billing_sandbox SA permission service_billing.component_manage @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfp0 | stawi_dev_billing_sandbox SA permission service_billing.invoice_manage @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfpg | stawi_dev_billing_sandbox SA permission service_billing.invoice_view @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfq0 | stawi_dev_billing_sandbox SA permission service_billing.payment_collect @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfqg | stawi_dev_billing_sandbox SA permission service_billing.plan_manage @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfr0 | stawi_dev_billing_sandbox SA permission service_billing.subscription_manage @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfrg | stawi_dev_billing_sandbox SA permission service_billing.subscription_view @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksfs0 | stawi_dev_billing_sandbox SA permission service_billing.tier_manage @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksft0 | stawi_dev_billing_sandbox SA permission service_checkout.checkout_session_create @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |
| dc90q2jfukkn5upksftg | stawi_dev_billing_sandbox SA permission service_checkout.checkout_session_view @ d7j42dspf2tfev9jfh40 | apps/tenancy/migrations/0001/20261204_07_stawi_dev_billing_sandbox.sql |

## Geolocation and Trustage schedule calls (2026-12-08)
| xid | purpose | file |
|-----|---------|------|
| dcc8kfsumab10j0j81fg | service_geolocation SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261208_01_geolocation_trustage_schedules.sql |
| dcc8kfsumab10j0j81g0 | trustage client recipient https://api.stawi.org/geolocation | apps/tenancy/migrations/0001/20261208_01_geolocation_trustage_schedules.sql |
| dcc8kfsumab10j0j81gg | service_geolocation SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261208_01_geolocation_trustage_schedules.sql |
| dcc8kfsumab10j0j81h0 | trustage SA grant service_geolocation partition_tree | apps/tenancy/migrations/0001/20261208_01_geolocation_trustage_schedules.sql |
| dcc8kfsumab10j0j81hg | service_geolocation SA permission service_trustage.workflow_manage | apps/tenancy/migrations/0001/20261208_01_geolocation_trustage_schedules.sql |
| dcc8kfsumab10j0j81i0 | service_geolocation SA permission service_trustage.workflow_view | apps/tenancy/migrations/0001/20261208_01_geolocation_trustage_schedules.sql |
| dcc8kfsumab10j0j81ig | trustage SA permission service_geolocation.scheduler_run | apps/tenancy/migrations/0001/20261208_01_geolocation_trustage_schedules.sql |

## Refund and layaway grants: service-billing → payment refund, service-commerce → billing (2026-12-10)
| xid | purpose | file |
|-----|---------|------|
| dccsrgjfukkhc4qe87h0 | service_commerce SA recipient https://api.stawi.org/billing | apps/tenancy/migrations/0001/20261210_01_refund_layaway_grants.sql |
| dccsrgjfukkhc4qe87hg | service_commerce SA grant service_billing partition_tree | apps/tenancy/migrations/0001/20261210_01_refund_layaway_grants.sql |
| dccsrgjfukkhc4qe87i0 | service_commerce SA permission service_billing.invoice_view | apps/tenancy/migrations/0001/20261210_01_refund_layaway_grants.sql |
| dccsrgjfukkhc4qe87ig | service_commerce SA permission service_billing.invoice_manage | apps/tenancy/migrations/0001/20261210_01_refund_layaway_grants.sql |
| dccsrgjfukkhc4qe87j0 | service_commerce SA permission service_billing.payment_record | apps/tenancy/migrations/0001/20261210_01_refund_layaway_grants.sql |
| dccsrgjfukkhc4qe87jg | service_commerce SA permission service_billing.credit_note_issue | apps/tenancy/migrations/0001/20261210_01_refund_layaway_grants.sql |
| dccsrgjfukkhc4qe87k0 | service_billing SA permission service_payment.payment_refund | apps/tenancy/migrations/0001/20261210_01_refund_layaway_grants.sql |

## service_ats profile contacts: service-ats → service_profile at the root (2026-12-10)
| xid | purpose | file |
|-----|---------|------|
| dcd4g9rfukkpsio67u50 | service_ats SA grant service_profile partition_only | apps/tenancy/migrations/0001/20261210_02_service_ats_profile_contacts.sql |
| dcd4g9rfukkpsio67u5g | service_ats SA permission service_profile.contact_manage | apps/tenancy/migrations/0001/20261210_02_service_ats_profile_contacts.sql |
| dcd4g9rfukkpsio67u60 | service_ats SA permission service_profile.profile_view | apps/tenancy/migrations/0001/20261210_02_service_ats_profile_contacts.sql |

## Secret settings reads: payment and notification integrations → service_setting setting_secret_read (2026-12-10)
| xid | purpose | file |
|-----|---------|------|
| dcd5dh3fukkjmpuq5n2g | service_payment_fincra SA permission service_setting.setting_secret_read | apps/tenancy/migrations/0001/20261210_03_settings_secret_read_grants.sql |
| dcd5dh3fukkjmpuq5n30 | service_payment_paysafe SA permission service_setting.setting_secret_read | apps/tenancy/migrations/0001/20261210_03_settings_secret_read_grants.sql |
| dcd5dh3fukkjmpuq5n3g | service_notification_whatsapp SA permission service_setting.setting_secret_read | apps/tenancy/migrations/0001/20261210_03_settings_secret_read_grants.sql |
| dcd5dh3fukkjmpuq5n40 | service_notification_africastalking SA permission service_setting.setting_secret_read | apps/tenancy/migrations/0001/20261210_03_settings_secret_read_grants.sql |

## Tenancy audit producer: service-tenancy → service_audit audit_create (2026-12-10)
| xid | purpose | file |
|-----|---------|------|
| dcd71hrfukktr9ecee9g | service_tenancy SA recipient https://api.stawi.org/audit | apps/tenancy/migrations/0001/20261210_04_tenancy_audit_producer.sql |
| dcd71hrfukktr9eceea0 | service_tenancy SA grant service_audit partition_tree | apps/tenancy/migrations/0001/20261210_04_tenancy_audit_producer.sql |
| dcd71hrfukktr9eceeag | service_tenancy SA permission service_audit audit_create | apps/tenancy/migrations/0001/20261210_04_tenancy_audit_producer.sql |

## Daymark public clients (2026-12-17)
| xid | what | file |
|-----|------|------|
| dchut1spf2t1v36tt6v0 | Daymark prod /profile audience | apps/tenancy/migrations/0001/20261217_partition_daymark.sql |
| dchut1spf2t2042lp1j0 | Daymark dev /profile audience | apps/tenancy/migrations/0001/20261217_partition_daymark_development.sql |

## Daymark service audience (2026-12-18)
| xid | what | file |
|-----|------|------|
| dcijfqspf2t02p7e7rhg | Daymark prod /daymark audience | apps/tenancy/migrations/0001/20261218_01_daymark_service_audience.sql |
| dcijfqspf2t02p7e7ri0 | Daymark dev /daymark audience | apps/tenancy/migrations/0001/20261218_01_daymark_service_audience.sql |

## Dodo connection reads: service-payment-dodo → service_setting setting_secret_read (2026-12-18)
| xid | purpose | file |
|-----|---------|------|
| dcij4krfukko3hia17fg | service_payment_dodo SA permission service_setting.setting_secret_read | apps/tenancy/migrations/0001/20261218_01_service_payment_dodo_secret_read.sql |

## Overdo conversations: service_overdo and bot_overdo SAs, notification → trustage, trustage and Stawi app → overdo (2026-12-18)
| xid | purpose | file |
|-----|---------|------|
| dcinh94pf2tc541s3750 | service_overdo bot profile | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37c0 | bot_overdo bot profile (the Overdo bot in the Stawi app) | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s375g | service_overdo SA recipient https://api.stawi.org/notification | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s3760 | service_overdo SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s376g | service_overdo SA authorization policy | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s3770 | service_overdo SA grant service_notification partition_only @ Stawi partition | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s3780 | service_overdo SA grant service_trustage partition_only @ root | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s378g | service_overdo SA permission notification_send @ Stawi partition | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s3790 | service_overdo SA permission template_manage @ Stawi partition | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s379g | service_overdo SA permission event_ingest @ root | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37a0 | service_overdo SA permission workflow_manage @ root | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37ag | service_overdo SA permission workflow_view @ root | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37cg | bot_overdo SA recipient https://api.stawi.org/chat-drone | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37d0 | bot_overdo SA recipient https://api.stawi.org/notification | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37dg | bot_overdo SA authorization policy | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37e0 | bot_overdo SA grant service_chat partition_only @ Stawi partition | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37eg | bot_overdo SA grant service_notification partition_only @ Stawi partition | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37f0 | bot_overdo SA permission room_create | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37fg | bot_overdo SA permission stawi_room_resolve | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37g0 | bot_overdo SA permission event_send | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37gg | bot_overdo SA permission stawi_card_post | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37h0 | bot_overdo SA permission notification_send | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37hg | bot_overdo SA permission notification_status_update | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37i0 | trustage SA recipient https://api.stawi.org/overdo | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37ig | service-notification SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37j0 | service-notification SA grant service_trustage partition_only @ root | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37jg | service-notification SA permission service_trustage.workflow_manage | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37k0 | service-notification SA permission service_trustage.workflow_view | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37kg | Stawi chat app (prod) recipient https://api.stawi.org/overdo | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |
| dcinh94pf2tc541s37l0 | Stawi chat app (dev) recipient https://api.stawi.org/overdo | apps/tenancy/migrations/0001/20261219_01_overdo_conversations.sql |

## Tenancy ensures bot profiles: service-tenancy → service_profile bot_profile_ensure (2026-12-18)
| xid | purpose | file |
|-----|---------|------|
| dcilf4bfukkt5hmufm80 | service_tenancy SA permission service_profile bot_profile_ensure | apps/tenancy/migrations/0001/20261218_02_tenancy_bot_profile_ensure.sql |

## Sign-in reclaims contacts: service-authentication → service_profile contact_reclaim (2026-12-19)
| xid | purpose | file |
|-----|---------|------|
| dcirpnrfukknocc146d0 | service_authentication SA permission service_profile contact_reclaim | apps/tenancy/migrations/0001/20261219_01_sign_in_contact_reclaim.sql |

## Checkout reads partition payment-method settings: service-payment-checkout → service_setting setting_view (2026-12-19)
| xid | purpose | file |
|-----|---------|------|
| dcj1ikjfukkjc9323q4g | service_checkout SA recipient https://api.stawi.org/settings | apps/tenancy/migrations/0001/20261219_03_checkout_settings_view.sql |
| dcj1ikjfukkjc9323q50 | service_checkout SA grant service_setting partition_tree @ root | apps/tenancy/migrations/0001/20261219_03_checkout_settings_view.sql |
| dcj1ikjfukkjc9323q5g | service_checkout SA permission service_setting setting_view | apps/tenancy/migrations/0001/20261219_03_checkout_settings_view.sql |

## Dodo reads payment status before refunding a duplicate: service-payment-dodo → service_payment payment_status_view (2026-12-19)
| xid | purpose | file |
|-----|---------|------|
| dcjarsjfukkq83md2umg | service_payment_dodo SA permission service_payment payment_status_view | apps/tenancy/migrations/0001/20261219_05_service_payment_dodo_status_view.sql |

## Checkout refunds duplicate payments: service-payment-checkout → service_payment payment_refund (2026-12-19)

| ID | Purpose | File |
|----|---------|------|
| dcj4hsrfukkgckdo4ci0 | service_checkout SA permission service_payment payment_refund | apps/tenancy/migrations/0001/20261219_04_checkout_payment_refund.sql |

## Service-affiliate account, policy and trustage grants; service-redirect trustage grant (2026-12-25)
| xid | purpose | file |
|-----|---------|------|
| dcn90c3fukkm4f5ct150 | service_affiliate SA authorization policy | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct15g | service_affiliate SA grant service_trustage partition_tree @ root | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct160 | service_affiliate SA grant service_notification partition_tree @ root | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct16g | service_affiliate SA grant service_ledger partition_tree @ root | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct170 | service_affiliate SA grant service_payment partition_tree @ root | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct17g | service_affiliate SA grant service_profile partition_tree @ root | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct180 | trustage SA grant service_affiliate partition_tree @ root | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct18g | service_affiliate SA permission service_trustage workflow_manage | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct190 | service_affiliate SA permission service_trustage workflow_view | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct19g | service_affiliate SA permission service_notification template_manage | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct1a0 | service_affiliate SA permission service_ledger transaction_manage | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct1ag | service_affiliate SA permission service_payment payment_send | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct1b0 | service_affiliate SA permission service_payment payment_status_view | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct1bg | service_affiliate SA permission service_profile profile_view | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct1c0 | trustage SA permission service_affiliate job_run | apps/tenancy/migrations/0001/20261225_01_service_affiliate_grants.sql |
| dcn90c3fukkm4f5ct1cg | service_redirect SA grant service_trustage partition_tree @ root | apps/tenancy/migrations/0001/20261225_02_service_redirect_trustage.sql |
| dcn90c3fukkm4f5ct1d0 | service_redirect SA permission service_trustage workflow_manage | apps/tenancy/migrations/0001/20261225_02_service_redirect_trustage.sql |
| dcn90c3fukkm4f5ct1dg | service_redirect SA permission service_trustage workflow_view | apps/tenancy/migrations/0001/20261225_02_service_redirect_trustage.sql |

## service_tradeflow SA and Tradeflow reminder automation (2026-12-26)
| xid | purpose | file |
|-----|---------|------|
| dcnsk03fukklf9iu9gig | service_tradeflow SA client | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gj0 | service_tradeflow service account | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gjg | service_tradeflow SA placeholder profile | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gk0 | service_tradeflow SA authorization policy | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gkg | service_tradeflow SA recipient https://api.stawi.org/tradeflow | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gl0 | service_tradeflow SA recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9glg | service_tradeflow SA recipient https://api.stawi.org/tenancy | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gm0 | service_tradeflow SA recipient https://api.stawi.org/notification | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gmg | service_tradeflow SA recipient https://api.stawi.org/trustage | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gu0 | trustage client recipient https://api.stawi.org/tradeflow | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gn0 | service_tradeflow SA grant service_trustage partition_tree | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gng | service_tradeflow SA grant service_notification partition_tree | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9go0 | service_tradeflow SA grant service_profile partition_tree | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gog | service_tradeflow SA grant service_tenancy partition_tree | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gp0 | service_tradeflow SA permit workflow_view | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gpg | service_tradeflow SA permit workflow_manage | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gq0 | service_tradeflow SA permit notification_send | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gqg | service_tradeflow SA permit template_manage | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gr0 | service_tradeflow SA permit template_view | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9grg | service_tradeflow SA permit profile_view | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gs0 | service_tradeflow SA permit partition_view | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |
| dcnsk03fukklf9iu9gsg | service_tradeflow SA permit partition_manage | apps/tenancy/migrations/0001/20261226_02_service_tradeflow.sql |

## Tradeflow public client (2026-12-26)
| xid | purpose | file |
|-----|---------|------|
| dcnsjsrfukkldad99j3g | Tradeflow public client recipient https://api.stawi.org/profile | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |
| dcnsjsrfukkldad99j40 | Tradeflow public client recipient https://api.stawi.org/tradeflow | apps/tenancy/migrations/0001/20261226_partition_tradeflow.sql |

## Tradeflow business workspaces (2026-12-27)
| xid | purpose | file |
|-----|---------|------|
| dcoc8gbfukknrk9l2is0 | Tradeflow workspaces container partition (parent of every business) | apps/tenancy/migrations/0001/20261227_01_tradeflow_workspaces.sql |
| dcoc8gbfukknrk9l2isg | service_tradeflow SA permit access_manage | apps/tenancy/migrations/0001/20261227_01_tradeflow_workspaces.sql |
| dcoc8gbfukknrk9l2it0 | service_tradeflow SA permit role_manage | apps/tenancy/migrations/0001/20261227_01_tradeflow_workspaces.sql |
| dcoc8gbfukknrk9l2itg | service_tradeflow SA permit permission_grant | apps/tenancy/migrations/0001/20261227_01_tradeflow_workspaces.sql |

## Tradeflow staff member access_view (2026-12-27)
| xid | purpose | file |
|-----|---------|------|
| dcoh0irfukki672igp5g | service_tradeflow SA permit access_view | apps/tenancy/migrations/0001/20261227_02_tradeflow_member_access_view.sql |

## Stawi CV company profiles (2026-12-27)
| xid | purpose | file |
|-----|---------|------|
| dcpatsprof0000000001 | service_ats SA permit profile_create | apps/tenancy/migrations/0001/20261227_03_service_ats_company_profiles.sql |
| dcpatsprof0000000002 | service_ats SA permit profile_update | apps/tenancy/migrations/0001/20261227_03_service_ats_company_profiles.sql |
| dcpatssfileaud000001 | service_ats client recipient https://api.stawi.org/files | apps/tenancy/migrations/0001/20261227_04_service_ats_company_logo_files.sql |
| dcpatssfilegrt000001 | service_ats SA grant service_file partition_tree | apps/tenancy/migrations/0001/20261227_04_service_ats_company_logo_files.sql |
| dcpatssfileprm000001 | service_ats SA permit content_upload | apps/tenancy/migrations/0001/20261227_04_service_ats_company_logo_files.sql |

## Tradeflow ATS hire import audience (2027-01-02)
| xid | purpose | file |
|-----|---------|------|
| dctfatsaud0000000001 | service-tradeflow client recipient https://api.stawi.org/ats | apps/tenancy/migrations/0001/20270102_01_tradeflow_ats_audience.sql |

## Tradeflow profile access in workspaces (2027-01-02)
| xid | purpose | file |
|-----|---------|------|
| dctfprofgrant0000001 | service_tradeflow SA grant service_profile partition_descendants @ Tradeflow workspaces container | apps/tenancy/migrations/0001/20270102_02_tradeflow_profile_service.sql |
| dctfprofperm000000001 | service_tradeflow SA permit profile_view | apps/tenancy/migrations/0001/20270102_02_tradeflow_profile_service.sql |
| dctfprofperm000000002 | service_tradeflow SA permit profile_create | apps/tenancy/migrations/0001/20270102_02_tradeflow_profile_service.sql |
| dctfprofperm000000003 | service_tradeflow SA permit profile_update | apps/tenancy/migrations/0001/20270102_02_tradeflow_profile_service.sql |
| dctfprofperm000000004 | service_tradeflow SA permit contact_manage | apps/tenancy/migrations/0001/20270102_02_tradeflow_profile_service.sql |

## Tradeflow platform-root profile grants (2027-01-02)
| xid | purpose | file |
|-----|---------|------|
| dctfprofrootperm00001 | service_tradeflow SA permit profile_create | apps/tenancy/migrations/0001/20270102_03_tradeflow_root_profile_grants.sql |
| dctfprofrootperm00002 | service_tradeflow SA permit profile_update | apps/tenancy/migrations/0001/20270102_03_tradeflow_root_profile_grants.sql |
| dctfprofrootperm00003 | service_tradeflow SA permit contact_manage | apps/tenancy/migrations/0001/20270102_03_tradeflow_root_profile_grants.sql |

## Trustage ATS admin audience (2027-01-02)
| xid | purpose | file |
|-----|---------|------|
| dctrustats0000000001 | trustage client recipient https://api.stawi.org/ats | apps/tenancy/migrations/0001/20270102_04_trustage_ats_audience.sql |

## Matching billing refund grant (2027-01-02)
| xid | purpose | file |
|-----|---------|------|
| dcmrefundprod0000001 | opportunities-matching SA permit invoice_refund (prod Stawi CV partition) | apps/tenancy/migrations/0001/20270102_05_matching_billing_refund_grant.sql |
| dcmrefunddev00000002 | opportunities-matching SA permit invoice_refund (dev Stawi CV partition) | apps/tenancy/migrations/0001/20270102_05_matching_billing_refund_grant.sql |

## Service identity relationship ownership for Tradeflow (2027-01-02)
| xid | purpose | file |
|-----|---------|------|
| dctfidaud00000000001 | service-tradeflow client recipient https://api.stawi.org/identity | apps/tenancy/migrations/0001/20270102_06_service_identity_relationships.sql |
| dctfidgrant000000001 | service_tradeflow SA grant service_identity partition_descendants @ Tradeflow workspaces container | apps/tenancy/migrations/0001/20270102_06_service_identity_relationships.sql |
| dctfidperm0000000001 | service_tradeflow SA permit business_relationship_view | apps/tenancy/migrations/0001/20270102_06_service_identity_relationships.sql |
| dctfidperm0000000002 | service_tradeflow SA permit business_relationship_manage | apps/tenancy/migrations/0001/20270102_06_service_identity_relationships.sql |
