import zipfile
import os

project_folder = r"C:\Users\USER\Desktop\blackbox\threatradar"
output_zip = r"C:\Users\USER\Desktop\threatradar.zip"

with zipfile.ZipFile(output_zip, 'w', zipfile.ZIP_DEFLATED) as zipf:
    for root, dirs, files in os.walk(project_folder):
        for file in files:
            filepath = os.path.join(root, file)
            arcname = os.path.relpath(filepath, project_folder)  # keeps folder structure
            zipf.write(filepath, arcname)

print("✅ Project zipped successfully!")
