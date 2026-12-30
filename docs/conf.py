"""Sphinx configuration. Build with: poetry run sphinx-build -W --keep-going docs site"""

project = "Pufferblow"
author = "Pufferblow contributors"
copyright = f"%Y, {author}"

extensions = ["myst_parser", "sphinx_copybutton"]
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

# The pages are Markdown, read by MyST. Heading anchors keep links like
# ``operations.md#cli-quick-reference`` working.
myst_heading_anchors = 4
myst_enable_extensions = ["colon_fence", "deflist"]

html_theme = "furo"
html_title = "Pufferblow"
html_baseurl = "https://docs.pufferblow.space/"
html_theme_options = {
    "source_repository": "https://github.com/PufferBlow/pufferblow/",
    "source_branch": "main",
    "source_directory": "docs/",
}
