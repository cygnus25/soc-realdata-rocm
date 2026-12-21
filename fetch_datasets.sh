#!/usr/bin/env bash
# Fetch REAL public cybersecurity datasets on the Linux VM ONLY.
# (Never run on Windows — AV/Defender may quarantine real .evtx attack samples.)
set -euo pipefail

DATA_DIR="${DATA_DIR:-$HOME/soc-realdata-rocm/real_data}"
mkdir -p "$DATA_DIR/loghub" "$DATA_DIR/spamassassin"

echo "=== 1/5: Python deps (pyyaml, python-evtx) ==="
python3 -c "import yaml, Evtx" 2>/dev/null || {
  apt-get -qq update
  apt-get -qq install -y python3-yaml python3-pip bzip2 unzip curl git >/dev/null
  pip3 install --quiet --break-system-packages python-evtx pyyaml
}

echo "=== 2/5: LogPAI Loghub real 2k server logs (Apache, Linux, OpenSSH) ==="
curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/Apache/Apache_2k.log" -o "$DATA_DIR/loghub/Apache_2k.log"
curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log" -o "$DATA_DIR/loghub/Linux_2k.log"
curl -fsSL "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log" -o "$DATA_DIR/loghub/OpenSSH_2k.log" \
  || curl -fsSL "https://raw.githubusercontent.com/logpai/loghub-2.0/main/2k_dataset/OpenSSH/OpenSSH_2k.log" -o "$DATA_DIR/loghub/OpenSSH_2k.log"
wc -l "$DATA_DIR"/loghub/*.log

echo "=== 3/5: OTRF/Security-Datasets (sparse clone, real recorded JSON attacks) ==="
if [ ! -d "$DATA_DIR/otrf" ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/OTRF/Security-Datasets.git "$DATA_DIR/otrf"
  git -C "$DATA_DIR/otrf" sparse-checkout set datasets/atomic/windows/credential_access datasets/atomic/windows/execution datasets/atomic/windows/lateral_movement datasets/atomic/windows/persistence datasets/atomic/windows/discovery datasets/atomic/windows/defense_evasion
fi
echo "OTRF zip count: $(find "$DATA_DIR/otrf" -name '*.zip' | wc -l)"

echo "=== 4/5: sbousseaden/EVTX-ATTACK-SAMPLES (real .evtx captures) ==="
if [ ! -d "$DATA_DIR/evtx_samples" ]; then
  git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git "$DATA_DIR/evtx_samples"
fi
echo "EVTX count: $(find "$DATA_DIR/evtx_samples" -name '*.evtx' | wc -l)"

echo "=== 5/5: SigmaHQ/sigma (sparse clone, real community rules) + SpamAssassin ==="
if [ ! -d "$DATA_DIR/sigmahq" ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma.git "$DATA_DIR/sigmahq"
  git -C "$DATA_DIR/sigmahq" sparse-checkout set rules/windows/process_creation rules/linux
fi
echo "SigmaHQ yml count: $(find "$DATA_DIR/sigmahq" -name '*.yml' | wc -l)"

for arc in 20030228_easy_ham.tar.bz2 20030228_hard_ham.tar.bz2 20030228_spam.tar.bz2; do
  if [ ! -f "$DATA_DIR/spamassassin/$arc" ]; then
    echo "Downloading $arc..."
    curl -fsSL "https://spamassassin.apache.org/old/publiccorpus/$arc" -o "$DATA_DIR/spamassassin/$arc"
    tar -xjf "$DATA_DIR/spamassassin/$arc" -C "$DATA_DIR/spamassassin/"
  fi
done
echo "SpamAssassin extracted:"
ls -d "$DATA_DIR"/spamassassin/*/ | head -n 10

echo "=== ALL REAL DATASETS READY ($DATA_DIR) ==="
du -sh "$DATA_DIR"/*
