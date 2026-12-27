def test_config_weights_sum_to_one():
    from cybersentinel import config
    total = config.W_CLASSIFIER + config.W_ANOMALY + config.W_BEHAVIOR
    assert abs(total - 1.0) < 1e-9


def test_scapy_imports():
    from scapy.all import conf  # noqa: F401
