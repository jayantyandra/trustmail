# Local Reference Logos (Optional)

To enable offline visual impersonation comparison in `src/vision_analyzer.py`,
place trusted brand logo images (`.png`, `.jpg`, `.jpeg`, `.webp`) in this directory,
for example:

- `microsoft.png`
- `google.png`
- `paypal.png`

If this directory contains no images, the vision module safely skips reference-logo comparison and notes that no reference logos are configured.
