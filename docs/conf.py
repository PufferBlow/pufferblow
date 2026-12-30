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

# Logo, fonts and the stylesheet live in _static. The fonts are served from
# here, not a font CDN, so reading the docs tells no third party about you.
html_static_path = ["_static"]
html_css_files = ["pufferblow.css"]
html_favicon = "_static/favicon.svg"

pygments_style = "friendly"
pygments_dark_style = "material"

_fonts = {
    "font-stack": '"Barlow", ui-sans-serif, system-ui, sans-serif',
    "font-stack--monospace": '"JetBrains Mono", ui-monospace, Menlo, monospace',
}

html_theme_options = {
    "light_logo": "logo-light.svg",
    "dark_logo": "logo-dark.svg",
    "light_css_variables": {
        **_fonts,
        "color-brand-primary": "#1c1408",
        "color-brand-content": "#5a46c4",
        "color-brand-visited": "#5a46c4",
        "color-background-primary": "#fbf9f4",
        "color-background-secondary": "#f3efe4",
        "color-background-hover": "#ebe5d6",
        "color-background-border": "#e2dbc8",
        "color-foreground-primary": "#1c1408",
    },
    "dark_css_variables": {
        "color-brand-primary": "#f2f2f2",
        "color-brand-content": "#a99cf2",
        "color-brand-visited": "#a99cf2",
        "color-background-primary": "#0a0a0a",
        "color-background-secondary": "#121212",
        "color-background-hover": "#1f1f1f",
        "color-background-border": "#242424",
        "color-foreground-primary": "#f2f2f2",
    },
    "source_repository": "https://github.com/PufferBlow/pufferblow/",
    "source_branch": "main",
    "source_directory": "docs/",
}
