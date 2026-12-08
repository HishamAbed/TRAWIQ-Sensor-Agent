import unittest

from monitoring.traffic_stats import TrafficStats


def _packet():
    return {
        "source_ip": "192.168.10.10",
        "destination_ip": "192.168.10.20",
        "source_port": 51515,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_size": 74,
        "timestamp": "2026-12-08T18:00:00+00:00",
    }


class TrafficFlowIdentityTests(unittest.TestCase):
    def test_same_five_tuple_gets_new_id_for_a_new_flow_instance(self):
        first_sensor_session = TrafficStats()
        second_sensor_session = TrafficStats()

        first_sensor_session.process_packet(_packet())
        second_sensor_session.process_packet(_packet())

        first_id = first_sensor_session.get_flows()[0]["flow_id"]
        second_id = second_sensor_session.get_flows()[0]["flow_id"]

        self.assertNotEqual(first_id, second_id)

    def test_reverse_direction_packets_stay_in_the_same_flow(self):
        stats = TrafficStats()
        forward = _packet()
        reverse = {
            **_packet(),
            "source_ip": "192.168.10.20",
            "destination_ip": "192.168.10.10",
            "source_port": 443,
            "destination_port": 51515,
        }

        stats.process_packet(forward)
        first_id = stats.get_flows()[0]["flow_id"]
        stats.process_packet(reverse)

        flows = stats.get_flows()
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["flow_id"], first_id)
        self.assertEqual(flows[0]["total_packets"], 2)

    def test_reused_five_tuple_after_expiration_gets_new_id(self):
        stats = TrafficStats(idle_timeout=0)
        stats.process_packet(_packet())
        first_id = stats.get_flows()[0]["flow_id"]

        expired = stats.flush_expired()
        self.assertEqual(len(expired), 1)

        stats.process_packet(_packet())
        second_id = stats.get_flows()[0]["flow_id"]

        self.assertNotEqual(first_id, second_id)


if __name__ == "__main__":
    unittest.main()
