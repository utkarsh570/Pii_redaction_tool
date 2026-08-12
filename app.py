from flask import Flask, request, send_file, render_template_string
from pathlib import Path
import tempfile
import os

from redaction_tool import redact_docx

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>PII Redaction Tool</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 700px;
            margin: 60px auto;
            padding: 20px;
        }

        h1 {
            color: #222;
        }

        p {
            color: #555;
        }

        form {
            border: 1px solid #ddd;
            padding: 25px;
            border-radius: 10px;
        }

        button {
            margin-top: 20px;
            padding: 10px 20px;
            cursor: pointer;
            border: none;
            border-radius: 5px;
        }
    </style>
</head>

<body>

    <h1>PII Redaction Tool</h1>

    <p>
        Upload a DOCX file and the tool will detect personally
        identifiable information and replace it with synthetic alternatives.
    </p>

    <form action="/redact" method="post" enctype="multipart/form-data">

        <input
            type="file"
            name="file"
            accept=".docx"
            required
        >

        <br>

        <button type="submit">
            Redact PII
        </button>

    </form>

</body>
</html>
"""


@app.route("/")
def home():
    return render_template_string(HTML)


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/redact", methods=["POST"])
def redact():

    uploaded_file = request.files.get("file")

    if uploaded_file is None:
        return {"error": "No file uploaded"}, 400

    if not uploaded_file.filename.lower().endswith(".docx"):
        return {"error": "Only DOCX files are supported"}, 400

    with tempfile.TemporaryDirectory() as temp_dir:

        temp_dir = Path(temp_dir)

        input_path = temp_dir / "input.docx"
        output_path = temp_dir / "redacted.docx"
        report_path = temp_dir / "report.json"

        uploaded_file.save(input_path)

        redact_docx(
            input_path,
            output_path,
            report_path
        )

        # Read the generated DOCX into memory before the
        # temporary directory is cleaned up.
        with open(output_path, "rb") as f:
            output_data = f.read()

    from io import BytesIO

    return send_file(
        BytesIO(output_data),
        as_attachment=True,
        download_name="Redacted_Document.docx",
        mimetype=(
            "application/vnd.openxmlformats-officedocument."
            "wordprocessingml.document"
        )
    )

if __name__ == "__main__":

    port = int(os.environ.get("PORT", 5000))

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )