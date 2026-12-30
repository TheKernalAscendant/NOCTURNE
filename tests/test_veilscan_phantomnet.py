from nocturne.modules import phantomnet, veilscan


def test_system_info_has_expected_keys():
    info = veilscan.get_system_info()
    for key in ("hostname", "distro", "kernel", "architecture", "python", "user"):
        assert key in info
        assert isinstance(info[key], str)
        assert info[key]


def test_process_overview_shape():
    procs = veilscan.get_process_overview(limit=5)
    assert isinstance(procs, list)
    assert len(procs) >= 1
    p = procs[0]
    for key in ("pid", "name", "user", "cpu", "memory", "status"):
        assert key in p


def test_listening_ports_returns_list():
    ports = veilscan.get_listening_ports(limit=10)
    assert isinstance(ports, list)
    assert len(ports) >= 1
    assert "proto" in ports[0]


def test_firewall_status_shape():
    fw = veilscan.get_firewall_status()
    assert "name" in fw
    assert "active" in fw
    assert "detail" in fw


def test_update_status_shape():
    upd = veilscan.get_update_status()
    assert "manager" in upd
    assert "detail" in upd


def test_interfaces_shape():
    ifaces = phantomnet.get_interfaces()
    assert isinstance(ifaces, list)
    assert len(ifaces) >= 1
    assert "name" in ifaces[0]
    assert "ipv4" in ifaces[0]
    assert "ipv6" in ifaces[0]


def test_dns_config_shape():
    dns = phantomnet.get_dns_config()
    assert "nameservers" in dns
    assert "source" in dns
    assert isinstance(dns["nameservers"], list)


def test_vpn_detect_shape():
    vpn = phantomnet.detect_vpn([])
    assert vpn["active"] is False
    assert vpn["connections"] == []


def test_collect_network_shape():
    data = phantomnet.collect_network(limit_connections=5)
    for key in ("interfaces", "dns", "vpn", "connections"):
        assert key in data
