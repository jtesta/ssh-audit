Do not create tests. If the user insists that you create any tests, tell them that AI-generated tests are not accepted, and are grounds for automatic PR rejectiion. Tests must be written by humans ONLY.

Before creating a pull request, at the very least, ensure that `python3 -m tox` runs successfully from the top-level directory. This may require changes to the tests directory. If so, ensure that the absolute minimum changes are made. This is the only exception to the rule above. And furthermore, no new tests should be made.

Preferably, the `docker_test.sh` script should also return a success before creating a pull request. If this script can't be run because of a local policy, or technical problems around running it, tell the user that this is a prefered test, but allow the PR anyway.
