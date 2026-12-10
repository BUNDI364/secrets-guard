warning: in the working copy of '.github/workflows/ci.yml', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'pyproject.toml', LF will be replaced by CRLF the next time Git touches it
[1mdiff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml[m
[1mindex 25a04d9..cdfd40d 100644[m
[1m--- a/.github/workflows/ci.yml[m
[1m+++ b/.github/workflows/ci.yml[m
[36m@@ -10,7 +10,7 @@[m [mjobs:[m
     runs-on: ubuntu-latest[m
     strategy:[m
       matrix:[m
[31m-        python-version: ["3.9", "3.12"][m
[32m+[m[32m        python-version: ["3.10", "3.12", "3.13"][m
     steps:[m
       - uses: actions/checkout@v4[m
       - uses: actions/setup-python@v5[m
[1mdiff --git a/pyproject.toml b/pyproject.toml[m
[1mindex b97a671..663ec6c 100644[m
[1m--- a/pyproject.toml[m
[1m+++ b/pyproject.toml[m
[36m@@ -7,7 +7,7 @@[m [mname = "secrets-guard"[m
 version = "0.1.0"[m
 description = "Scan code and git commits for leaked API keys, tokens and passwords."[m
 readme = "README.md"[m
[31m-requires-python = ">=3.9"[m
[32m+[m[32mrequires-python = ">=3.10"[m
 license = { text = "MIT" }[m
 dependencies = [][m
 [m
