# Choosing defenses for a small relay

## Start with the risk

A relay accepts traffic from networks you do not control. Stolen credentials can consume bandwidth. A broad peer policy can expose internal destinations. Excessive scanning on a tiny VM can interrupt legitimate calls. Losing access to a single administrator account can leave the system unmaintainable.

Choose tools using actual memory headroom, sustained packets per second, certificate lifetime, transfer limits, who receives alerts and how fast someone can respond. These are illustrative starting points for a lab, separate from vendor guarantees.

| Available resources | Start with | Add only once measured |
| --- | --- | --- |
| 1 vCPU and around 1 GiB | Firewall, SSH keys, recovery console, limited allocations, security updates, small rotating logs, provider traffic alerts | Lightweight SSH-only bans if needed. Scan a read-only snapshot on a separate host. |
| 2 vCPUs and 2–4 GiB | Previous controls plus an SSH-only Fail2Ban jail, scheduled integrity checks and an external availability check | Run low-priority checks when idle. Record peak memory, packet loss and CPU before adding a scanner. |
| 4 or more vCPUs and 8 GiB or more | Central alerts and protected off-host logs. Profile load with consenting clients. | Consider host malware scanning or a separate network sensor. Test detection-only operation before considering inline prevention. |

[ClamAV documents its memory requirements](https://docs.clamav.net/manual/Installing/Docker.html) including spikes when updating signatures. Reserve capacity for the application, kernel and signature updates. Even large instances need measurements. An inline filter can misclassify media bursts and break calls.

## Baseline checklist

- Require MFA for the provider, DNS and source control. Test the provider recovery console. Use separate named administrators and an emergency procedure. Verify a second independent key login and sudo before restricting SSH. Use `sudo sshd -t` and inspect effective policy before a reload. Avoid changing multiple access paths at once.
- Protect SSH at the provider and host. If using Fail2Ban, start with only the SSH jail. Avoid generic bans on UDP or TURN authentication challenges. An entire shared campus can appear under one public address.
- Apply vendor security updates and monitor reboot requirements. Review the [Ubuntu automatic update guide](https://documentation.ubuntu.com/server/how-to/security/automatic-updates/). Keep rollback access and a maintenance window.
- Use separate operator and service identities. Limit the shared secret to trusted server processes. Use credential expiry, user quotas, capacity limits and transfer alerts. Never distribute the static secret to students or test websites.
- Deny private, link-local, loopback and multicast peers. The local guard limits same-host UDP to the allocation range. This example is for one directly assigned IPv4 only. Multi-address hosts, NAT and IPv6 require a fresh review of every local destination and peer path.
- Monitor service failures, time sync, certificate expiry, repeated authentication failures, aggregate traffic, disk use and packet loss. A successful TCP connection alone does not prove a successful relay.
- If using AIDE, create a baseline after checking the original image, authorized keys, service units and installed packages. Protect an independent copy. Investigate changes before refreshing it.
- Keep raw logs and traffic captures private. Avoid logging credential material or collecting media. For suspected compromise, isolate, preserve evidence, revoke exposed access, rebuild from verified inputs and rotate credentials. Avoid automatic file deletion.

## Classroom exercise

Compare an SSH ban, an integrity monitor, a malware scanner and a network intrusion sensor. For each, identify what it can observe, what it can prevent, what it costs, what produces a false alarm and who handles the alert. Choose the smallest set that addresses your own threat model. Record the memory and network behavior during the relay check, then explain the assumptions behind your choice.
