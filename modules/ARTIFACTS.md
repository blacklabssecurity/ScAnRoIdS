# External module artifact template

Use `<tool>_<customer>_<scope>_<YYYYMMDD>_<HHMMSS>_<run-id>.txt` for target-specific text reports. Pass the scope to the shared `artifact_output` helper. For single-target results, use the IP or hostname. For reports shared across targets, use the first host and a count of additional hosts. Include every endpoint and the evidence source in the report body. Offline or session-wide outputs may use a workload or input label in place of a host.

```python
return artifact_output(ctx, result, "tool_name", f"TARGET: {host}\n", scope=host)
```

The helper sanitizes and truncates the scope and retains the runner's timestamp and random suffix. The suffix distinguishes runs created in the same second. Keep credentials, URL queries, and local filesystem paths out of the scope. Keep existing artifact paths readable when updating a module.

For a new module, document the input and output, select applicable records from the session, pass structured arguments to the shared runner, and test artifact naming and failure handling with synthetic fixtures. See the [adapter guide](../docs/ARCHITECTURE.md#adding-an-adapter).
