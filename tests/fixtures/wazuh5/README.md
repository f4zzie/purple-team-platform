Documents that Wazuh 5.0.0 wrote on 25 December 2026 into `wazuh-events-v5-system-activity` and
`wazuh-findings-v5-system-activity`, copied unchanged from the indexer. A Wazuh 4.14.12 agent read the audit lines of
the five lab cases from a file: the `id` record is the one in `../wazuh/`, the others were written in the same
format. The agent ran in a container, which is why the host reports Amazon Linux. The finding comes from the lab's
own rule (`lab/manager/rule.json`). Nothing in them was written by hand. No personal data.
