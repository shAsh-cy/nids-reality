# 1. Hexagonal architecture with enforced layers
**Decision.** `domain → ports → application → adapters → bootstrap → interfaces`, checked by import-linter.
New datasets, exporters, models and split schemes are new classes registered in `bootstrap/container.py`.
**Why.** The study compares interchangeable parts, so the parts must not know each other.
