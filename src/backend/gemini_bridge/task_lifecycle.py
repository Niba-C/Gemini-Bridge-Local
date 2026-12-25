"""Owner-configured lifetime of fixed Tier 2 tasks; never a model argument."""

CONNECTION_BOUND = "connection_bound"
MANAGED_JOB = "managed_job"


def task_lifecycle(spec: dict) -> str:
    mode = spec.get("lifecycle", CONNECTION_BOUND)
    if mode not in (CONNECTION_BOUND, MANAGED_JOB):
        raise ValueError("Task lifecycle must be 'connection_bound' or 'managed_job'.")
    return mode
