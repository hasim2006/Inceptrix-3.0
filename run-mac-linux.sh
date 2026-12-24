#!/bin/sh
cd "$(dirname "$0")/web" && (sleep 1; (open http://127.0.0.1:4173 || xdg-open http://127.0.0.1:4173) 2>/dev/null) & node server.mjs
