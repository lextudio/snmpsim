"""Variation module standing in for a backend which is temporarily down."""


def init(**context):
    pass


def variate(oid, tag, value, **context):
    raise RuntimeError("backend is down")


def shutdown(**context):
    pass
