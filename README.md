# Build a WebRTC TURN relay

A hands-on class exercise in network traversal, Linux administration and responsible use of AI tools. Start with a free offline exercise. The optional live exercise uses a disposable VPS, a domain you control and a small, authenticated coturn service.

**Success means two independent allocations exchange a different payload in each direction.** A listening port or a successful STUN response alone falls short of that test.

[Run offline](#1-start-offline) · [Choose a host](#2-choose-a-host) · [Install](#4-install-the-packages) · [Verify](#8-test-both-directions) · [Size the defenses](docs/security.md) · [Explore AI tools](docs/ai-lab.md)

## What the server does

WebRTC peers try to find a working network path using ICE. STUN helps a client learn the address seen by a server. TURN supplies a relay address when direct connectivity fails. The application still needs a way to exchange offers, answers and candidates. The [TURN standard](https://www.rfc-editor.org/rfc/rfc8656.html) describes allocations, permissions and data forwarding.

```text
Browser A  <----- application signaling ----->  Browser B
    |                                              |
    |    authenticated allocations and permissions |
    +----->  relay socket A  <-->  relay socket B <+
              same server, different UDP ports
```

This lab uses a native Linux service, IPv4, expiring credentials, an output firewall guard and TLS. The two clients in the included probe run on the server. A second, external experiment shows which questions a local check cannot answer.

## 1. Start offline

Select **Use this template**, create your own repository and clone it, or download the source. In the project directory use Python 3.10 or newer. No third-party Python libraries are required.

```bash
python3 -B lab/render.py --example
python3 -B tests/test_lab.py
```

Windows users can substitute `py -3` for `python3`. The example prints deliberately unusable settings for `relay.example.org` and `192.0.2.10`. It creates no accounts or files. The tests use loopback sockets to model the challenge, reciprocal permissions and data transfer. Expect four tests and `OK`. No rented server is needed for this part.

**Prediction exercise** — Which event requires permission, allocating a new address or forwarding to a peer? Why might both allocations succeed while calls fail only when both people use the same relay?

## 2. Choose a host

Search for a Linux VPS in a region near your class. Compare at least two offers using the provider’s network terms and billing calculator. Obtain course approval before incurring costs. A single VPS per class or group can suffice for the controlled lab.

| Check before ordering | Why it matters |
| --- | --- |
| Fresh Ubuntu Server 24.04 LTS VM with full systemd and nftables access | The steps use Ubuntu packages and a dedicated service account. Shared web hosting is unsuitable. |
| One stable, directly assigned public IPv4 | The address must appear on an interface in the guest. A provider doing one-to-one NAT, CGNAT, or IPv6-only hosting needs a different configuration. |
| UDP allowed, including a configurable block of high ports | Both the provider firewall and host firewall must permit media. Ask about relay or VoIP restrictions. |
| Independent browser or serial console, recovery mode, snapshots and MFA | Recovery must work if your SSH session fails. |
| Price, transfer allowance, egress rate, IPv4 surcharge and cancellation | Compare the total. Stopping a VM may leave billable disks, addresses and snapshots. Set a budget alert. |
| Access to a DNS zone and an instructor-approved test domain | The TLS experiment needs a real name and a certificate you can renew. |

Start with 1–2 vCPUs, 1–2 GiB of RAM and enough disk for the OS and logs for a small controlled experiment. These are starting estimates. Check load, packet loss and bandwidth instead of assuming a call capacity. Read the [security and sizing guide](docs/security.md) before provisioning.

For a rough egress estimate, two users each sending 1 Mbit/s through one relay generate about 2 Mbit/s leaving the host. One hour is about 0.9 GB before overhead. Compare that estimate with the provider’s billing definition.

## 3. Prepare DNS and recovery

1. Create a fresh VM with a named sudo administrator and an SSH public key. Verify its host-key fingerprint from the provider console. Keep that console open and confirm a second SSH login and sudo before tightening access.
2. Create a DNS-only A record for your own relay name. Use the VPS IPv4. Leave off HTTP proxying and AAAA records for this IPv4-only exercise. Do not reuse a production name or any employer server.
3. At the provider firewall permit administration only from your trusted source. Keep public TURN listeners closed until you have installed the guard and authentication. Use the default TCP 22 for the SSH examples below. Adjust the rule before enabling UFW if your port differs.
4. Copy your reviewed project directory to the VM. Run the following from its root. Type the values when prompted. These are the public DNS name and address of your own lab VM. No password belongs in these shell variables.

```bash
read -r -p 'Lab DNS name: ' LAB_HOST
read -r -p 'Assigned IPv4: ' LAB_IP
getent ahostsv4 "$LAB_HOST"
ip -4 address show
timedatectl show -p NTPSynchronized
sudo sshd -t
sudo ss -lntu
```

Stop if the name resolves to an unexpected address, the public address is absent, the clock is wrong or another service owns the requested ports. Check both DNS and guest configuration before changing any firewall.

## 4. Install the packages

Use only a new, dedicated teaching VM. Installing coturn can start its distribution service. Keep network access restricted and stop that service before configuring the lab unit. If another TURN or web service is already in use, choose a separate VM.

```bash
sudo apt-get update
sudo apt-get install -y coturn python3 nftables ufw certbot openssl unattended-upgrades
sudo systemctl disable --now coturn.service
sudo useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin labrelay
id labrelay
sudo passwd -S labrelay
sudo ufw status verbose
```

Check that the service identity is locked and belongs only to its private group. Do not add it to sudo. The scripts intentionally decline to reuse an existing configuration directory. For a new exercise use a clean image.

## 5. Protect the network

| Port | Purpose | Scope |
| --- | --- | --- |
| TCP 22 | Operator SSH | Restrict to the trusted admin source at the provider. Confirm access first. |
| TCP 80 | Standalone HTTP-01 validation | Allow at both firewalls for initial issuance and renewal. No web app runs here. |
| UDP and TCP 3478 | STUN and authenticated TURN | Test clients |
| TCP 5349 | TURN over TLS | Test clients |
| UDP 55000–55063 | Relay allocations | Peer traffic, including two clients using this same host |

The lab assumes an empty firewall policy. Keep the provider console open. Review each command and confirm the SSH rule before enabling UFW. Do not reset a shared firewall. Confirm another login afterward.

```bash
sudo ufw allow 22/tcp
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 80/tcp
sudo ufw enable
sudo ufw status verbose
```

The following command generates a random shared secret on the VM and puts it in a protected configuration file outside Git. Never post this file, the certificate key, generated credentials or screenshots of them. Review the [coturn options](https://github.com/coturn/coturn/blob/master/examples/etc/turnserver.conf) and [Ubuntu firewall guidance](https://documentation.ubuntu.com/security/security-features/network/firewall/).

```bash
sudo python3 -I lab/render.py --install --host "$LAB_HOST" --ip "$LAB_IP"
sudo nft -c -f /etc/turn-lab/guard.nft
sudo stat -c '%a %U:%G %n' /etc/turn-lab /etc/turn-lab/turnserver.conf
```

The directory should be `750 root:labrelay` and the runtime configuration `640 root:labrelay`. The renderer creates the firewall file as root-only. The guard permits the service identity to contact its own public destination only for local UDP between the specified relay ports. Private, metadata and multicast peers remain restricted. Never resolve a denial by enabling unrestricted peers.

## 6. Obtain a certificate

Confirm DNS and allow inbound TCP 80 at the provider. [Certbot’s standalone method](https://certbot.eff.org/) needs that port. Only run this on a VM with port 80 available. Follow the interactive prompts and use a real contact address you control. Certificate transparency can make the DNS name public.

```bash
sudo certbot certonly --standalone --cert-name "$LAB_HOST" -d "$LAB_HOST"
sudo install -D -o root -g root -m 0750 lab/cert-hook.in /etc/letsencrypt/renewal-hooks/deploy/turn-lab
sudo env RENEWED_LINEAGE="/etc/letsencrypt/live/$LAB_HOST" /etc/letsencrypt/renewal-hooks/deploy/turn-lab
sudo openssl x509 -in /etc/turn-lab/chain.pem -noout -dates
sudo systemctl enable --now certbot.timer
sudo certbot renew --dry-run
```

Leave the validation route available while using HTTP-01 auto-renewal. If the course forbids inbound HTTP, arrange a supported automated DNS challenge with a narrowly scoped credential outside this project. A real renewal restarts this dedicated relay to load the certificate and can interrupt sessions.

## 7. Start coturn

Read the service file before installing. The privileged pre-start step loads only the root-owned nftables file. The server process runs under the restricted account. A guard failure stops startup. If `nft -c` rejects the syntax, check the installed nftables version and OS image before proceeding.

```bash
sudo install -m 0644 lab/turn-lab.service.in /etc/systemd/system/turn-lab.service
sudo systemd-analyze verify /etc/systemd/system/turn-lab.service
sudo systemctl daemon-reload
sudo systemctl enable --now turn-lab.service
sudo systemctl is-active turn-lab.service
sudo nft -n list table ip course_relay
sudo ss -lntu | grep -E ':(3478|5349)\b'
```

## 8. Test both directions

Run the on-host test first. Only use it on your own lab. It reads the protected config locally and checks that the relay address is bound here. No private credential appears in the command or success report.

```bash
sudo python3 -I lab/check_relay.py --config /etc/turn-lab/turnserver.conf
```

Expect three lines reporting two-way success over UDP, TCP and TLS client connections. All three use UDP for relay-to-peer traffic. TCP clients are supported even with TCP peer relaying switched off. The probe asks for short-lived allocations and releases them when finished. It validates certificate trust and the DNS name on the TLS connection.

The two test clients bind to loopback and connect to the public listener. That keeps replies to their temporary client ports separate from traffic between the two public relay allocations. Keep the self-address guard and the loopback peer denial in place. A passing local check still needs an external test.

After those checks pass, add the media rules and mirror them at the provider firewall. Limit testing to the agreed class window and trusted client networks where possible.

```bash
sudo ufw allow 3478/udp
sudo ufw allow 3478/tcp
sudo ufw allow 5349/tcp
sudo ufw allow 55000:55063/udp
sudo ufw status verbose
```

For an external check, use two consenting participants on separate networks and a class WebRTC client with its own signaling channel. A trusted backend should issue brief, per-user TURN credentials after authenticating the student. The credential creation in `lab/check_relay.py` is a local protocol example. **Never put the long-term key into a web page.** Supply the clients with your own host, transport, temporary username and temporary credential. Force relay-only ICE in the test clients. Confirm both selected candidates are relays and send test data in both directions. A data channel is sufficient. Keep media devices off unless the exercise requires them.

## 9. Troubleshoot, report and clean up

| Observation | Next check |
| --- | --- |
| Example works but install refuses | Check the guest IP, DNS, dedicated identity and whether a previous directory exists. |
| First allocation receives an authentication challenge | Expected. A repeat failure suggests a realm, clock or credential problem. |
| Peer permission denied | Identify the second allocation and check the peer policy. Keep restrictions intact. |
| Both allocations exist but no data arrives | Check the exact UDP range and guard counters at the host, then compare the provider rules. |
| UDP works and TLS fails | Verify name, chain, expiry and whether the service group can read the protected copy. |
| Local succeeds and remote fails | Compare external ACLs, DNS, application signaling and client transport restrictions. |
| Service fails after restart | Read the narrow local time window using `sudo journalctl -u turn-lab --since '10 minutes ago'`. Keep raw output private. |

Submit a network diagram, a cost estimate, an explanation of the first challenge, the three test outcomes, one observed failure and its fix, and a redacted health summary. Add the [optional AI exploration](docs/ai-lab.md) if assigned. Keep identifying details out of submissions.

At the end, stop the service with `sudo systemctl disable --now turn-lab.service`. Close the provider media rules and remove the test DNS record. Revoke any class API access. With instructor approval, destroy the disposable VPS, any test snapshots and separately billed IPs or disks. Confirm billing has stopped. Never perform this teardown on shared or production infrastructure.
