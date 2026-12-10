#!/usr/bin/env python3
"""Monta o painel num único index.html autocontido (CSS + JS embutidos)."""
import pathlib

base = pathlib.Path('/home/user/agent-state/workspace/painel')
head = (base / 'src/head.html').read_text()
css = (base / 'src/styles.css').read_text()
body = (base / 'src/body.html').read_text()
app = (base / 'src/app.js').read_text()

out = (head
       .replace('<!--STYLES-->', css)
       .replace('<!--BODY-->', body)
       .replace('<!--SCRIPT-->', app))
dest = base / 'index.html'
dest.write_text(out)
print('index.html', dest.stat().st_size, 'bytes')
