"""Offline tests for the XML CMDB and event-query surface of FortiSIEMClient.

The XML bodies below are hand-written to match FortiSIEM's documented shapes,
using RFC 5737 documentation addresses only. No appliance, no network.
"""

from __future__ import annotations

import httpx
import pytest

from pyfortisiem import FortiSIEMClient, FortiSIEMError
from pyfortisiem.models import CmdbDevice
from pyfortisiem.xmlutil import xml_error, xml_to_dict

DEVICE_XML = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<devices><device><organization id="1" name="Super"/><accessIp>192.0.2.10</accessIp>
<name>ExampleFW-01</name><naturalId>ExampleFW-01</naturalId><approved>true</approved>
<unmanaged>false</unmanaged><deviceType><vendor>Fortinet</vendor><model>FortiGate</model>
<version>7.4</version></deviceType></device></devices>"""

TWO_DEVICES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<devices><device><organization id="1" name="Super"/><accessIp>192.0.2.10</accessIp>
<name>ExampleFW-01</name><approved>true</approved><unmanaged>false</unmanaged></device>
<device><organization id="1" name="Super"/><accessIp>192.0.2.11</accessIp>
<name>ExampleSW-02</name><approved>false</approved><unmanaged>true</unmanaged></device></devices>"""

EMPTY_DEVICES_XML = '<?xml version="1.0" encoding="UTF-8" standalone="no"?><devices/>'

NO_SUCH_DEVICE_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<response requestId="0" timestamp="1796687587679">
    <error code="20">
        <description>No such device found by '198.51.100.250</description>
    </error>
</response>"""

QUERY_SUBMIT_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<response requestId="405537646551502848" timestamp="1796687709465">
    <result><error code="0"/><expireTime>1796705709353</expireTime></result>
</response>"""

PROGRESS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<response requestId="0" timestamp="1796687709686">
    <result><error code="0"/><progress>{pct}</progress></result>
</response>"""

RESULTS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<response requestId="405537646551502848" timestamp="1796687716728">
    <result>
        <error code="0"/>
        <queryResult queryId="1134050" start="0" totalCount="2">
            <events>
                <event>
                    <dataStr/>
                    <attributes>
                        <attribute name="reptDevIpAddr">192.0.2.10</attribute>
                        <attribute name="rawEventMsg">a & b</attribute>
                    </attributes>
                    <eventType>Example-Event</eventType>
                    <id>0</id>
                </event>
                <event>
                    <dataStr/>
                    <attributes>
                        <attribute name="reptDevIpAddr">192.0.2.10</attribute>
                    </attributes>
                    <eventType>Example-Event</eventType>
                    <id>1</id>
                </event>
            </events>
        </queryResult>
    </result>
</response>"""


def _client(handler) -> FortiSIEMClient:
    return FortiSIEMClient(
        "fortisiem.example.com:443",
        "admin",
        "pw",
        domain="Super",
        transport=httpx.MockTransport(handler),
    )


# ---------------------------------------------------------------------------
# xml_to_dict matches the xmltodict shape the connector indexes into
# ---------------------------------------------------------------------------


def test_xml_to_dict_single_device_is_a_dict_and_repeats_become_lists():
    doc = xml_to_dict(DEVICE_XML)
    device = doc["devices"]["device"]
    assert isinstance(device, dict)
    assert device["accessIp"] == "192.0.2.10"
    assert device["organization"] == {"@id": "1", "@name": "Super"}
    assert device["deviceType"]["model"] == "FortiGate"

    doc = xml_to_dict(TWO_DEVICES_XML)
    assert [d["name"] for d in doc["devices"]["device"]] == ["ExampleFW-01", "ExampleSW-02"]


def test_xml_to_dict_empty_element_is_none_and_bare_ampersand_survives():
    assert xml_to_dict(EMPTY_DEVICES_XML) == {"devices": None}
    events = xml_to_dict(RESULTS_XML)["response"]["result"]["queryResult"]["events"]["event"]
    assert events[0]["attributes"]["attribute"][1]["#text"] == "a & b"
    assert events[0]["dataStr"] is None


def test_xml_error_reads_top_level_and_result_error_blocks():
    assert xml_error(xml_to_dict(NO_SUCH_DEVICE_XML)) == (
        "20",
        "No such device found by '198.51.100.250",
    )
    assert xml_error(xml_to_dict(QUERY_SUBMIT_XML)) == ("0", None)
    assert xml_error(xml_to_dict(DEVICE_XML)) == (None, None)


# ---------------------------------------------------------------------------
# CMDB devices
# ---------------------------------------------------------------------------


def test_cmdb_devices_returns_typed_list_and_passes_range_filter():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["params"] = dict(request.url.params)
        seen["auth"] = request.headers["authorization"]
        return httpx.Response(200, text=DEVICE_XML, headers={"content-type": "text/plain"})

    devices = _client(handler).cmdb_devices(
        organization="Super", include_ips="192.0.2.0-192.0.2.255"
    )
    assert seen["path"] == "/phoenix/rest/cmdbDeviceInfo/devices"
    assert seen["params"] == {"organization": "Super", "includeIps": "192.0.2.0-192.0.2.255"}
    assert seen["auth"].startswith("Basic ")
    assert len(devices) == 1
    assert isinstance(devices[0], CmdbDevice)
    assert devices[0].name == "ExampleFW-01"
    assert devices[0].access_ip == "192.0.2.10"
    assert devices[0].approved is True
    assert devices[0].unmanaged is False
    assert devices[0].organization == "Super"
    assert devices[0].device_model == "FortiGate"
    assert devices[0].raw["accessIp"] == "192.0.2.10"


def test_cmdb_devices_empty_range_is_an_empty_list_not_a_keyerror():
    client = _client(lambda r: httpx.Response(200, text=EMPTY_DEVICES_XML))
    assert client.cmdb_devices(include_ips="198.51.100.0-198.51.100.255") == []


def test_cmdb_devices_error_20_is_empty_and_other_errors_raise():
    client = _client(lambda r: httpx.Response(200, text=NO_SUCH_DEVICE_XML))
    assert client.cmdb_devices() == []

    bad = _client(
        lambda r: httpx.Response(
            200,
            text=(
                '<?xml version="1.0"?><response><error code="500"><description>boom</description>'
                "</error></response>"
            ),
        )
    )
    with pytest.raises(FortiSIEMError, match="500"):
        bad.cmdb_devices()


def test_cmdb_devices_multiple_devices_keep_their_order():
    client = _client(lambda r: httpx.Response(200, text=TWO_DEVICES_XML))
    names = [d.name for d in client.cmdb_devices()]
    assert names == ["ExampleFW-01", "ExampleSW-02"]
    assert client.cmdb_devices()[1].approved is False


SINGLE_DEVICE_XML = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<device><organization id="1" name="Super"/><accessIp>192.0.2.10</accessIp>
<name>ExampleFW-01</name><naturalId>ExampleFW-01</naturalId><approved>true</approved>
<unmanaged>false</unmanaged><deviceType><vendor>Fortinet</vendor><model>FortiGate</model>
<version>7.4</version></deviceType></device>"""


def test_cmdb_device_by_ip_found_and_not_found():
    seen = {}

    def handler(request):
        seen["params"] = dict(request.url.params)
        if request.url.params.get("ip") == "192.0.2.10":
            return httpx.Response(200, text=SINGLE_DEVICE_XML)
        return httpx.Response(200, text=NO_SUCH_DEVICE_XML)

    client = _client(handler)
    found = client.cmdb_device("192.0.2.10", organization="Super")
    assert found is not None and found.name == "ExampleFW-01"
    assert seen["params"] == {"ip": "192.0.2.10", "loadDepend": "true", "organization": "Super"}
    assert client.cmdb_device("198.51.100.250") is None


# ---------------------------------------------------------------------------
# Event query lifecycle
# ---------------------------------------------------------------------------


def test_submit_event_query_returns_request_and_expiry_handle():
    seen = {}

    def handler(request):
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["ctype"] = request.headers["content-type"]
        seen["body"] = request.content.decode()
        return httpx.Response(200, text=QUERY_SUBMIT_XML)

    handle = _client(handler).submit_event_query("<Reports/>")
    assert handle == "405537646551502848,1796705709353"
    assert seen["method"] == "POST"
    assert seen["path"] == "/phoenix/rest/query/eventQuery"
    assert seen["ctype"].startswith("text/xml")
    assert seen["body"] == "<Reports/>"


def test_submit_event_query_error_code_raises():
    bad = (
        '<?xml version="1.0"?><response requestId="1"><result><error code="255"/>'
        "<expireTime>1</expireTime></result></response>"
    )
    with pytest.raises(FortiSIEMError, match="255"):
        _client(lambda r: httpx.Response(200, text=bad)).submit_event_query("<Reports/>")


def test_wait_for_event_query_polls_until_100_then_returns():
    progress = iter([40, 100])
    client = _client(lambda r: httpx.Response(200, text=PROGRESS_XML.format(pct=next(progress))))
    client.wait_for_event_query("1,2", timeout=10, interval=0)


def test_wait_for_event_query_times_out():
    client = _client(lambda r: httpx.Response(200, text=PROGRESS_XML.format(pct=10)))
    with pytest.raises(FortiSIEMError, match="still running"):
        client.wait_for_event_query("1,2", timeout=0, interval=0)


def test_event_query_results_is_the_xmltodict_shaped_response():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        return httpx.Response(200, text=RESULTS_XML)

    doc = _client(handler).event_query_results("405537646551502848,1796705709353", begin=0, end=2)
    assert seen["path"].endswith("/rest/query/events/405537646551502848,1796705709353/0/2")
    result = doc["response"]["result"]["queryResult"]
    assert result["@totalCount"] == "2"
    assert len(result["events"]["event"]) == 2
