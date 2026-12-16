#!/usr/bin/env bash
# The lab's network on H3 (docs/product/validation-plan.md, *The network* :134-178): the
# virtual machines' libvirt network in a private range of H3's own, which H3 routes. In the
# preparation, on the home network, H3 forwards it to the internet with NAT and the machines
# take DNS from libvirt; in the campaign, on the phone's hotspot, H3 forwards it to the internet
# with NAT, drops its forwarding to the rest of the hotspot's subnet except to PE, lets PE alone
# reach it from that subnet (:145-149), and admits only the lab's network and PE to S's
# published ports with a DOCKER-USER rule (:152); DHCP then gives DC as the DNS server (:167-168),
# and S's NTP client takes the time from DC (:172-173).
#
#   sudo bash lab-network.sh define|apply|time|status|remove --params <H3's parameter file>
#     [--experiment prep] [--dry-run]
#   define: --dns libvirt|dc [--replace]
#   apply: --phase home|hotspot
#   time: --ntp dc|default
#
# From the parameter file (../README.md): evidenceRoot; h3.network.name, .bridge, .address (H3's
# address on it, with its prefix), .dhcpRange (<first>,<last>), .domain and .dcAddress (DC's
# static address, outside the DHCP range); h3.uplink (H3's interface on the home network or the
# hotspot) and h3.peAddress (PE's static address in the hotspot's subnet), which the hotspot
# phase needs.
#
# define writes the libvirt network, forward mode "open", so that libvirt adds no firewall rule
# of its own, and starts it with autostart. --dns libvirt is the preparation's; --dns dc gives
# DC's address and the domain by DHCP. --replace redefines one that exists, refused while a
# running machine is attached to it; when the new definition fails, the earlier one is defined
# and started again. apply checks the network against the file, reads the uplink's subnet, then
# writes three chains of its own, each flushed and refilled, so it can run again: CG-LAB-FWD
# (from FORWARD), CG-LAB-NAT (from nat POSTROUTING) and CG-LAB-ADMIT (from DOCKER-USER, which
# Docker creates; the hotspot phase refuses without it). CG-LAB-ADMIT takes every connection
# Docker's DNAT made, that is to any of S's published ports, TCP or UDP, from any interface,
# and admits the lab's network, PE (the hotspot phase), and S's own containers (from a br-* or
# docker0 bridge); it drops the rest. It sets net.ipv4.ip_forward to 1 when it is 0, and keeps
# the earlier value in /run/cg-lab/ip_forward.prev for remove. The rules do not survive a
# reboot: run apply again after H3 starts, and after Docker restarts, then status. remove
# deletes the three chains and their jumps, not the network, and restores ip_forward, unless
# Docker runs by then (it needs 1). IPv6 is not filtered: the bundle publishes on 0.0.0.0. time
# writes /etc/systemd/timesyncd.conf.d/cg-lab.conf, NTP DC's address and no fallback server, and
# restarts systemd-timesyncd, Ubuntu 24.04's client (refused when it does not run); default
# removes that file. Its evidence: the network's XML, every rule and the clock's
# synchronization, as status prints them.
#
# Exit codes: 0 done, 1 failed, 2 refused (the usage, the mark, the parameter file, or the
# action's own precondition), with one line naming the reason.
set -euo pipefail
LAB_SCRIPT=lab-network
# shellcheck source=lab-lib.sh
. "$(dirname "$0")/lab-lib.sh"
LAB_ARGS=("$@")

action=${1-}
case "$action" in
  define | apply | time | status | remove) shift; LAB_SCRIPT=lab-network-$action ;;
  -h | --help) lab_usage ;;
  *) lab_usage_error "the action is define, apply, time, status or remove" ;;
esac
params=""
dns_mode=""
replace=0
phase=""
ntp=""
experiment=prep
while [ $# -gt 0 ]; do
  case "$1" in
    --params) params=${2-} ;;
    --dns) dns_mode=${2-} ;;
    --phase) phase=${2-} ;;
    --ntp) ntp=${2-} ;;
    --experiment) experiment=${2-} ;;
    --replace) replace=1; shift; continue ;;
    --dry-run) LAB_DRY_RUN=1; shift; continue ;;
    *) lab_usage_error "unknown argument: $1" ;;
  esac
  [ $# -ge 2 ] || lab_usage_error "$1 needs a value"
  shift 2
done
lab_is_name "$experiment" || lab_usage_error "--experiment is a name such as prep"
case "$action" in
  define) case "$dns_mode" in libvirt | dc) ;; *) lab_usage_error "--dns is libvirt (the preparation) or dc (the campaign)" ;; esac ;;
  apply) case "$phase" in home | hotspot) ;; *) lab_usage_error "--phase is home or hotspot" ;; esac ;;
  time) case "$ntp" in dc | default) ;; *) lab_usage_error "--ntp is dc or default" ;; esac ;;
esac

# A libvirt bridge's name that none of S's Docker bridges takes (CG-LAB-ADMIT admits br-* and
# docker0 as S's own).
lab_is_lab_bridge() { lab_is_iface "$1" && [[ $1 != br-* ]] && [[ $1 != docker* ]]; }

lab_guard H3 "$params"
lab_param evidence_root evidenceRoot lab_is_lab_path "an absolute path with a cg-lab, cglab or cg-evidence folder"
lab_param net_name h3.network.name lab_is_name "a libvirt network's name"
lab_param bridge h3.network.bridge lab_is_lab_bridge "an interface name of at most 15 characters, not br-* or docker*"
lab_param address h3.network.address lab_is_cidr "H3's address on the lab's network with its prefix, such as 10.77.0.1/24"
lab_param dhcp_range h3.network.dhcpRange lab_is_range "<first>,<last>, two IPv4 addresses"
lab_param domain h3.network.domain lab_is_dns_name "a DNS name, such as cglab.internal"
lab_param dc_address h3.network.dcAddress lab_is_ipv4 "DC's static IPv4 address on the lab's network"
first=${dhcp_range%%,*}
last=${dhcp_range#*,}
lab_cidr_overlap "$first" "$address" && lab_cidr_overlap "$last" "$address" || lab_refuse_params "has h3.network.dhcpRange $dhcp_range outside h3.network.address $address"
[ "$(lab_ip2int "$first")" -le "$(lab_ip2int "$last")" ] || lab_refuse_params "has h3.network.dhcpRange $dhcp_range, whose first address is after its last"
lab_cidr_overlap "$dc_address" "$address" || lab_refuse_params "has h3.network.dcAddress $dc_address outside h3.network.address $address"
dc_int=$(lab_ip2int "$dc_address")
if [ "$dc_int" -ge "$(lab_ip2int "$first")" ] && [ "$dc_int" -le "$(lab_ip2int "$last")" ]; then
  lab_refuse_params "has h3.network.dcAddress $dc_address inside the DHCP range $dhcp_range"
fi
[ "$dc_address" != "${address%/*}" ] || lab_refuse_params "gives DC H3's own address ${address%/*}"
uplink=""
pe=""
if [ "$action" = apply ]; then
  lab_param uplink h3.uplink lab_is_iface "H3's interface on the home network or the hotspot"
  if [ "$phase" = hotspot ]; then
    lab_param pe h3.peAddress lab_is_ipv4 "PE's static IPv4 address in the hotspot's subnet"
  fi
else
  lab_param_opt pe h3.peAddress lab_is_ipv4 "PE's static IPv4 address in the hotspot's subnet"
fi

lab_require_root
lab_require_cmd virsh iptables ip sysctl systemctl
lab_evidence_init "$evidence_root" "$experiment" H3

ipt() { lab_run iptables -w "$@"; }

chain_exists() { iptables -w -t "$1" -n -L "$2" > /dev/null 2>&1; }

ensure_chain() {
  if chain_exists "$1" "$2"; then ipt -t "$1" -F "$2"; else ipt -t "$1" -N "$2"; fi
}

# Deletes every rule of <table> <parent> that jumps to <chain>, as `iptables -S` prints them.
drop_jumps() {
  local table=$1 parent=$2 chain=$3 line parts
  chain_exists "$table" "$parent" || return 0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    read -ra parts <<< "${line/#-A /-D }"
    ipt -t "$table" "${parts[@]}"
  done < <(iptables -w -t "$table" -S "$parent" 2> /dev/null | grep -E -- "-j $chain\$" || true)
}

remove_chain() {
  local table=$1 chain=$2
  chain_exists "$table" "$chain" || return 0
  ipt -t "$table" -F "$chain"
  ipt -t "$table" -X "$chain"
}

# The running machines that have an interface on the network (`virsh domiflist`: interface,
# type, source, model, MAC).
attached_running() {
  local d
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    if virsh domiflist "$d" 2> /dev/null | awk -v n="$net_name" '$2 == "network" && $3 == n { f = 1 } END { exit !f }'; then
      echo "$d"
    fi
  done < <(virsh list --state-running --name 2> /dev/null)
}

status() {
  lab_read network-xml virsh net-dumpxml "$net_name"
  lab_read dhcp-leases virsh net-dhcp-leases "$net_name"
  lab_read machines virsh list --all --name
  lab_read addresses ip -br addr
  lab_read routes ip -4 route
  lab_read ip-forward sysctl net.ipv4.ip_forward
  lab_read ip-forward-prev cat /run/cg-lab/ip_forward.prev
  lab_read forward-chain iptables -w -S FORWARD
  lab_read lab-forward iptables -w -S CG-LAB-FWD
  lab_read nat-postrouting iptables -w -t nat -S POSTROUTING
  lab_read lab-nat iptables -w -t nat -S CG-LAB-NAT
  lab_read docker-user iptables -w -S DOCKER-USER
  lab_read lab-admit iptables -w -v -S CG-LAB-ADMIT
  lab_read lab-fault iptables -w -S CG-LAB-FAULT
  lab_read timesync timedatectl show-timesync --all
  if [ -n "$pe" ]; then lab_read ping-pe ping -c 3 -W 2 "$pe"; fi
}

case "$action" in
  define)
    exists=0
    was_active=0
    if virsh net-uuid "$net_name" > /dev/null 2>&1; then exists=1; fi
    if [ "$exists" -eq 1 ]; then
      [ "$replace" -eq 1 ] || lab_die 2 "refused: the network $net_name exists; --replace redefines it"
      busy=$(attached_running | tr '\n' ' ')
      [ -z "$busy" ] || lab_die 2 "refused: running machines are attached to $net_name: $busy"
      if virsh net-list --name 2> /dev/null | grep -Fx "$net_name" > /dev/null; then was_active=1; fi
    fi
    prefix=${address#*/}
    xml="<network xmlns:dnsmasq='http://libvirt.org/schemas/network/dnsmasq/1.0'>
  <name>$net_name</name>
  <forward mode='open'/>
  <bridge name='$bridge' stp='on' delay='0'/>"
    if [ "$dns_mode" = dc ]; then
      xml+="
  <dns enable='no'/>"
    fi
    xml+="
  <ip address='${address%/*}' prefix='$prefix'>
    <dhcp>
      <range start='$first' end='$last'/>
    </dhcp>
  </ip>"
    if [ "$dns_mode" = dc ]; then
      xml+="
  <dnsmasq:options>
    <dnsmasq:option value='dhcp-option=option:dns-server,$dc_address'/>
    <dnsmasq:option value='dhcp-option=option:domain-name,$domain'/>
  </dnsmasq:options>"
    fi
    xml+="
</network>"
    xml_file="${LAB_EVIDENCE:-/tmp}/network-define.xml"
    lab_write "$xml_file" "$xml"
    old_file="${LAB_EVIDENCE:-/tmp}/network-before.xml"
    if [ "$exists" -eq 1 ]; then
      lab_run_to "$old_file" virsh net-dumpxml --inactive "$net_name"
      [ "$was_active" -eq 0 ] || lab_run virsh net-destroy "$net_name"
      lab_run virsh net-undefine "$net_name"
    fi
    lab_try virsh net-define "$xml_file"
    if [ "$LAB_RC" -ne 0 ]; then
      if [ "$exists" -eq 1 ]; then
        lab_log "the new definition failed: the earlier one is defined again"
        lab_try virsh net-define "$old_file"
        [ "$was_active" -eq 0 ] || lab_try virsh net-start "$net_name"
        lab_try virsh net-autostart "$net_name"
      fi
      status
      lab_die 1 "virsh net-define failed"
    fi
    lab_run virsh net-autostart "$net_name"
    lab_run virsh net-start "$net_name"
    status
    ;;

  apply)
    net_xml=$(virsh net-dumpxml "$net_name" 2> /dev/null || true)
    live_bridge=$(printf '%s\n' "$net_xml" | sed -n "s|.*<bridge name='\([^']*\)'.*|\1|p" | head -n 1)
    live_addr=$(printf '%s\n' "$net_xml" | sed -n "s|.*<ip address='\([^']*\)' prefix='\([0-9]*\)'.*|\1/\2|p" | head -n 1)
    up_cidr=$(ip -4 -o addr show dev "$uplink" scope global 2> /dev/null | awk '{ print $4; exit }' || true)
    if [ "$LAB_DRY_RUN" -eq 1 ]; then
      live_bridge=${live_bridge:-$bridge}
      live_addr=${live_addr:-$address}
      up_cidr=${up_cidr:-192.0.2.10/24}
      lab_log "dry run: uplink $uplink at $up_cidr (a placeholder where unread)"
    fi
    [ -n "$live_bridge" ] || lab_die 2 "refused: the network $net_name cannot be read (lab-network.sh define)"
    [ "$live_bridge" = "$bridge" ] && [ "$live_addr" = "$address" ] ||
      lab_die 2 "refused: the network $net_name has the bridge $live_bridge and $live_addr, the parameter file $bridge and $address"
    lab_is_cidr "$up_cidr" || lab_die 2 "refused: $uplink has no global IPv4 address"
    lab_addr=$(lab_cidr_network "$address")
    ! lab_cidr_overlap "$lab_addr" "$up_cidr" || lab_die 2 "refused: the lab's network $lab_addr overlaps $uplink's subnet $up_cidr"
    if [ "$phase" = hotspot ]; then
      lab_cidr_overlap "$pe" "$up_cidr" || lab_die 2 "refused: PE's $pe is not in $uplink's subnet $up_cidr (the hotspot changed it?)"
    fi
    lab_log "phase $phase: lab network $lab_addr on $bridge, uplink $uplink at $up_cidr${pe:+, PE $pe}"
    up_cidr=$(lab_cidr_network "$up_cidr")
    docker_user=1
    chain_exists filter DOCKER-USER || docker_user=0
    if [ "$phase" = hotspot ] && [ "$docker_user" -eq 0 ] && [ "$LAB_DRY_RUN" -eq 0 ]; then
      lab_die 2 "refused: Docker's DOCKER-USER chain does not exist (Docker with iptables: true must run)"
    fi

    fwd=$(sysctl -n net.ipv4.ip_forward 2> /dev/null || echo 0)
    if [ "$fwd" != 1 ]; then
      if [ ! -e /run/cg-lab/ip_forward.prev ]; then
        lab_run mkdir -p /run/cg-lab
        lab_write /run/cg-lab/ip_forward.prev "$fwd"
      fi
      lab_run sysctl -w net.ipv4.ip_forward=1
    fi

    # Forwarding: inside the bridge (bridged frames reach FORWARD once br_netfilter is loaded,
    # which Docker loads, and Docker's FORWARD policy is DROP); PE both ways; the rest of the
    # uplink's subnet dropped, its gateway included; the internet out, and its answers back.
    ensure_chain filter CG-LAB-FWD
    ipt -A CG-LAB-FWD -i "$bridge" -o "$bridge" -j ACCEPT
    if [ "$phase" = hotspot ]; then
      ipt -A CG-LAB-FWD -i "$bridge" -o "$uplink" -d "$pe" -j ACCEPT
      ipt -A CG-LAB-FWD -i "$uplink" -o "$bridge" -s "$pe" -j ACCEPT
    fi
    ipt -A CG-LAB-FWD -i "$bridge" -o "$uplink" -d "$up_cidr" -j DROP
    ipt -A CG-LAB-FWD -i "$bridge" -o "$uplink" -j ACCEPT
    ipt -A CG-LAB-FWD -i "$uplink" -o "$bridge" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ipt -A CG-LAB-FWD -i "$uplink" -o "$bridge" -j DROP
    if ! iptables -w -C FORWARD -j CG-LAB-FWD > /dev/null 2>&1; then ipt -I FORWARD 1 -j CG-LAB-FWD; fi

    # NAT to the internet, PE excepted: PE sees the machines' own addresses.
    ensure_chain nat CG-LAB-NAT
    [ "$phase" = home ] || ipt -t nat -A CG-LAB-NAT -s "$lab_addr" -d "$pe" -j RETURN
    ipt -t nat -A CG-LAB-NAT -s "$lab_addr" -o "$uplink" -j MASQUERADE
    if ! iptables -w -t nat -C POSTROUTING -j CG-LAB-NAT > /dev/null 2>&1; then ipt -t nat -I POSTROUTING 1 -j CG-LAB-NAT; fi

    # S's published ports: every connection Docker's DNAT made, from any interface, admitted
    # from the lab's network, PE and S's own containers alone.
    drop_jumps filter DOCKER-USER CG-LAB-ADMIT
    if [ "$docker_user" -eq 1 ] || [ "$LAB_DRY_RUN" -eq 1 ]; then
      ensure_chain filter CG-LAB-ADMIT
      ipt -A CG-LAB-ADMIT -i br-+ -j RETURN
      ipt -A CG-LAB-ADMIT -i docker0 -j RETURN
      ipt -A CG-LAB-ADMIT -s "$lab_addr" -j RETURN
      [ "$phase" = home ] || ipt -A CG-LAB-ADMIT -s "$pe" -j RETURN
      ipt -A CG-LAB-ADMIT -j DROP
      ipt -I DOCKER-USER 1 -m conntrack --ctstate DNAT --ctdir ORIGINAL -j CG-LAB-ADMIT
    else
      lab_log "no DOCKER-USER chain: Docker does not run, so S publishes no port to admit"
      remove_chain filter CG-LAB-ADMIT
    fi
    status
    ;;

  time)
    dropin=/etc/systemd/timesyncd.conf.d/cg-lab.conf
    [ "$LAB_DRY_RUN" -eq 1 ] || systemctl is-active --quiet systemd-timesyncd || lab_die 2 "refused: systemd-timesyncd does not run (chrony?): point that client at DC by hand"
    if [ "$ntp" = default ]; then
      lab_run rm -f "$dropin"
    else
      lab_run mkdir -p "$(dirname "$dropin")"
      lab_write "$dropin" "[Time]
NTP=$dc_address
FallbackNTP="
    fi
    lab_run systemctl restart systemd-timesyncd
    status
    ;;

  status)
    status
    ;;

  remove)
    drop_jumps filter FORWARD CG-LAB-FWD
    drop_jumps nat POSTROUTING CG-LAB-NAT
    drop_jumps filter DOCKER-USER CG-LAB-ADMIT
    remove_chain filter CG-LAB-FWD
    remove_chain nat CG-LAB-NAT
    remove_chain filter CG-LAB-ADMIT
    if [ -f /run/cg-lab/ip_forward.prev ]; then
      prev=$(cat /run/cg-lab/ip_forward.prev)
      if [ "$prev" = 0 ] && chain_exists filter DOCKER-USER; then
        lab_log "ip_forward stays 1: Docker runs now, and S's containers need it"
      elif [[ $prev =~ ^[01]$ ]]; then
        lab_run sysctl -w "net.ipv4.ip_forward=$prev"
      else
        lab_log "/run/cg-lab/ip_forward.prev holds '$prev': ip_forward is left as it is"
      fi
      lab_run rm -f /run/cg-lab/ip_forward.prev
    fi
    status
    ;;
esac
lab_log "done: $action"
