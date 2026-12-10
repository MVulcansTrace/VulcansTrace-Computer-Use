#!/bin/bash
# Successor wheel: double build + install.
# Runs as root in vtcu-cell under the operator qualification lock. Builds with
# the cell's /usr/bin/python3 (3.12) twice from the same git-archive inputs;
# requires byte-identical wheels. Installs to /opt/vtcu-f2close-8d946447/release
# and points vtcu-storaged at it (drop-in), then restarts the broker.
set -eu -o pipefail
C=/opt/vtcu-f2close-8d946447; cd /; umask 022
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INDEX=1
: "${SOURCE_DATE_EPOCH:?set to the successor commit time}"
cd "$C"
rm -rf inputs-a inputs-b wheel-a wheel-b
mkdir -p inputs-a inputs-b wheel-a wheel-b
/usr/bin/python3 -m venv --system-site-packages "$C/buildvenv"
"$C/buildvenv/bin/python" -m pip install --no-index --force-reinstall "$C/build-tools/setuptools-84.2.1-py3-none-any.whl"
for arm in a b; do
 tar --no-same-permissions --no-same-owner -xzf build-inputs.tar.gz -C "inputs-$arm"
 "$C/buildvenv/bin/python" -m pip wheel --no-build-isolation --no-cache-dir --no-deps --wheel-dir "$C/wheel-$arm" "$C/inputs-$arm"
done
cmp wheel-a/*.whl wheel-b/*.whl
sha256sum wheel-{a,b}/*.whl
/usr/bin/python3 -m venv --system-site-packages "$C/release"
"$C/release/bin/python" -I -m pip install --force-reinstall --no-index --no-deps --no-cache-dir "$C"/wheel-a/*.whl
cd /
"$C/release/bin/python" -I - "$C" <<'PY'
import hashlib,json,pathlib,sys,zipfile,src
root=pathlib.Path(src.__file__).resolve().parent.parent
base=pathlib.Path(sys.argv[1]); assert root.is_relative_to(base/'release'); w,=(base/'wheel-a').glob('*.whl')
with zipfile.ZipFile(w) as z:
 files=[i for i in z.namelist() if i.startswith('src/') and not i.endswith('/')]; assert all((root/i).read_bytes()==z.read(i) for i in files)
 print(json.dumps({'installed':str(root),'wheel':hashlib.file_digest(w.open('rb'),'sha256').hexdigest(),'equal_package_members':len(files),'native':{i:hashlib.sha256(z.read(i)).hexdigest() for i in files if i.endswith('.so')},'python':sys.version},indent=2))
PY
# Point the broker at the successor release (drop-in preserves the slot-groups drop-in).
mkdir -p /etc/systemd/system/vtcu-storaged.service.d
cat > /etc/systemd/system/vtcu-storaged.service.d/20-successor-release.conf <<EOF
[Service]
ExecStart=
ExecStart=$C/release/bin/python -I -B -m src.workers.storage_broker --store /var/lib/vtcu --socket /run/vtcu/store.sock
EOF
systemctl daemon-reload
systemctl restart vtcu-storaged.service
sleep 1
systemctl is-active vtcu-storaged.service
echo "BUILD_INSTALL_OK"
