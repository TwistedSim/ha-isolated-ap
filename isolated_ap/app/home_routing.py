"""Narrow Docker iptables compatibility exceptions for routed home access.

The authoritative AP deny policy remains in its independent inet nftables table.
An accept in that table alone cannot override Docker's FORWARD policy DROP.
"""

import shlex

from configuration import OWNER, require

CHAIN = "ISOLATED_AP_HOME"


def inspect(command):
    lines = command("iptables-nft", "-w", "5", "-S").stdout.splitlines()
    parsed = [shlex.split(line) for line in lines]
    exists = ["-N", CHAIN] in parsed
    if exists:
        rules = [p for p in parsed if p[:2] == ["-A", CHAIN]]
        require(bool(rules) and all("--comment" in p and p[p.index("--comment") + 1] == OWNER
                                   for p in rules), "routing chain is not owned by this add-on")
    references = [p for p in parsed if "-j" in p and p[p.index("-j") + 1] == CHAIN]
    for rule in references:
        require(rule == ["-A", "DOCKER-USER", "-m", "comment", "--comment", OWNER, "-j", CHAIN],
                "unexpected reference to the AP routing chain; inspect before cleanup")
    return parsed, exists, references


def remove(command):
    _, exists, references = inspect(command)
    for rule in references:
        command("iptables-nft", "-w", "5", "-D", *rule[1:])
    if exists:
        command("iptables-nft", "-w", "5", "-F", CHAIN)
        command("iptables-nft", "-w", "5", "-X", CHAIN)


def install(config, command):
    if not config.trusted_networks:
        return
    rules, exists, references = inspect(command)
    require(not exists and not references, "stale AP routing rules must be recovered before startup")
    if ["-N", "DOCKER-USER"] not in rules:
        require(["-P", "FORWARD", "ACCEPT"] in rules,
                "FORWARD is blocked and DOCKER-USER is absent; unsupported host firewall")
        return
    lines = ["*filter", f":{CHAIN} - [0:0]"]
    for subnet in config.trusted_networks:
        lines.append(f"-A {CHAIN} -i {config.ingress_interface} -o {config.interface} -s {subnet} -d {config.gateway.network} -m conntrack --ctstate NEW,ESTABLISHED,RELATED --ctdir ORIGINAL -m comment --comment {OWNER} -j ACCEPT")
        lines.append(f"-A {CHAIN} -i {config.interface} -o {config.ingress_interface} -s {config.gateway.network} -d {subnet} -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY --ctorigsrc {subnet} --ctorigdst {config.gateway.network} -m comment --comment {OWNER} -j ACCEPT")
    lines += [f"-A {CHAIN} -m comment --comment {OWNER} -j RETURN",
              f"-I DOCKER-USER 1 -m comment --comment {OWNER} -j {CHAIN}", "COMMIT", ""]
    command("iptables-nft-restore", "--wait", "5", "--noflush", input_text="\n".join(lines))
