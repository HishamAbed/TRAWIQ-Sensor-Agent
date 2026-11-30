
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventCategory(str, Enum):
    NETWORK_BEHAVIOR = "network_behavior"


RULE_CLASSIFICATION = {
    "HIGH_PACKET_VOLUME": {
        "severity": Severity.LOW,
        "category": EventCategory.NETWORK_BEHAVIOR,
        "subcategory": "high_packet_volume",
    },
    "HIGH_PACKET_RATE": {
        "severity": Severity.MEDIUM,
        "category": EventCategory.NETWORK_BEHAVIOR,
        "subcategory": "high_packet_rate",
    },
    "HIGH_BANDWIDTH": {
        "severity": Severity.MEDIUM,
        "category": EventCategory.NETWORK_BEHAVIOR,
        "subcategory": "high_bandwidth",
    },
}


def classify_rule(rule_id):
    """
    Return classification metadata for a detection rule.
    """

    classification = RULE_CLASSIFICATION.get(rule_id)

    if classification is None:
        return {
            "severity": Severity.MEDIUM.value,
            "category": "unknown",
            "subcategory": "unknown",
        }

    return {
        "severity": classification["severity"].value,
        "category": classification["category"].value,
        "subcategory": classification["subcategory"],
    }

