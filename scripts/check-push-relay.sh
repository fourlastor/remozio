#!/bin/sh
# Install, test and type-check the push relay Worker (push-relay/). Needs Node.js 22.18 or later and npm.
# The tests run the Worker in the local Workers runtime with fake Google endpoints; they need no account.
set -eu
cd "$(dirname "$0")/../push-relay"
npm ci --no-audit --no-fund
npm test
npm run typecheck
