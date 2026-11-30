from detection.classification import classify_rule


def test_high_packet_volume():
    result = classify_rule("HIGH_PACKET_VOLUME")

    assert result["severity"] == "low"
    assert result["category"] == "network_behavior"
    assert result["subcategory"] == "high_packet_volume"


def test_high_packet_rate():
    result = classify_rule("HIGH_PACKET_RATE")

    assert result["severity"] == "medium"
    assert result["category"] == "network_behavior"
    assert result["subcategory"] == "high_packet_rate"


def test_high_bandwidth():
    result = classify_rule("HIGH_BANDWIDTH")

    assert result["severity"] == "medium"
    assert result["category"] == "network_behavior"
    assert result["subcategory"] == "high_bandwidth"


def test_unknown_rule():
    result = classify_rule("UNKNOWN_RULE")

    assert result["severity"] == "medium"
    assert result["category"] == "unknown"
    assert result["subcategory"] == "unknown"


if __name__ == "__main__":
    test_high_packet_volume()
    test_high_packet_rate()
    test_high_bandwidth()
    test_unknown_rule()

    print("All classification tests passed!")
    