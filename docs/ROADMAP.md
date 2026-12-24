# Roadmap

Nothing here exists yet. The project is a prototype; the first two items are what separates it from a first beta. In order of use:

1. Test against a Windows lab host with Sysmon, and record the results.
2. Try it with an existing Wazuh installation and real daily volume, not only in the small lab.
3. Retention: delete events older than a chosen age, keep verdicts and evidence.
4. Scheduled campaigns, with a notice when a verdict gets worse.
5. A baseline from the user's own benign telemetry instead of the generated one.
6. Sigma correlation rules.
7. Further sources: Elastic and Splunk.
8. Export of accepted rules as a pull request to a rule repository.
9. Single sign-on through OpenID Connect.
