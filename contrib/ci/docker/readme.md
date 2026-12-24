# CI Docker helpers

This directory contains leftover Drone CI image rebuild scripts from the earlier Oxen Lokinet pipeline.

Current CI is GitHub Actions:

* `.github/workflows/CI.yaml` builds and pushes the Debian and Alpine images, and deploys docs to GitHub Pages
* `.github/workflows/nightly.yaml` publishes nightly images and a Linux musl static `llarpd` artifact

The Dockerfiles used by those workflows are `Dockerfile` and `Dockerfile.alpine` at the repository root.

If you still use `rebuild-docker-images.py`, log in to your own registry and update the image names. The historical registry was `registry.oxen.rocks`.
