# Contributing

Thanks for helping improve this project.

## Local Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Pull Request Checklist

- Keep the package zero-dependency (Python 3.10+ standard library only).
- Add or update unit tests in `tests/` for every behavior change.
- Update `CHANGELOG.md` for user-facing changes.
