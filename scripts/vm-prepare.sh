#!/usr/bin/env bash
# Run on the VM by lab.ps1, from the project directory, after each copy.
# Windows editors may leave CRLF line endings, which break scripts and .env.
find . -name generated -prune -o -type f \
  \( -name '*.sh' -o -name '*.yml' -o -name '*.yaml' -o -name '*.conf' -o -name '*.xml' \
     -o -name '*.py' -o -name '*.json' -o -name '.env' -o -name 'Dockerfile' \) \
  -exec sed -i 's/\r$//' {} +
if [ -f .env ]; then sed -i '1s/^\xef\xbb\xbf//' .env; chmod 600 .env; fi
