## Summary

<!-- What does this change and why? Link the issue if there is one. -->

## Security and ethics impact

<!-- Does this touch tenant isolation, ownership verification, the scope lock, notices,
     outbound requests or data retention? How was that tested? -->

## Checklist

- [ ] Tests added or updated, and `pytest --cov` passes (coverage at or above 80%)
- [ ] `ruff check .` and `ruff format --check .` pass
- [ ] No template disables auto-escaping and no inline scripts were added
- [ ] Outbound requests to user-supplied hosts use `core.netsafe`
- [ ] Imported data pass the scope lock before storage
- [ ] Documentation updated (`README.md`, `docs/`, `CHANGELOG.md`)
- [ ] Complies with the hard limits in `ETHICS.md`
