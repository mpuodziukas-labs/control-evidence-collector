#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
s=$(mktemp -d "${TMPDIR:-/tmp}/it.XXXXXX") && cp -R . "$s/w" && cd "$s/w" && python3 -c "p='collector.py';t=open(p).read();o='        if want != hashlib.sha256(raw).hexdigest():';assert t.count(o)==1;open(p,'w').write(t.replace(o,'        if False:'))" && python3 evaluate.py
