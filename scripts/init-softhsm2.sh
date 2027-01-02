#!/usr/bin/env bash
# Development-only helper: initializes a local SoftHSMv2 PKCS#11 token
# backed by OpenSSL 3.5 (ML-KEM / ML-DSA).
#
# Required env (explicit dev opt-in, no defaults for PINs):
#   PKCS11_USER_PIN   user PIN for the dev token
#   PKCS11_SO_PIN     security officer PIN for the dev token
# Optional env:
#   PKCS11_SLOT_LABEL        default: pqc-dev
#   SOFTHSM2_CONF            default: ${XDG_STATE_HOME:-$HOME/.local/state}/pqc-security-payment/softhsm2.conf
#   SOFTHSM2_UTIL            default: softhsm2-util (from PATH)
#   PKCS11_MODULE_PATH       printed at the end for use by pkcs11-smoke / pqc-broker
#
# Never use this token or these PINs in production; production uses Luna HSM.
set -euo pipefail

: "${PKCS11_USER_PIN:?set PKCS11_USER_PIN for the local dev token}"
: "${PKCS11_SO_PIN:?set PKCS11_SO_PIN for the local dev token}"

SLOT_LABEL="${PKCS11_SLOT_LABEL:-pqc-dev}"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}/pqc-security-payment"
SOFTHSM2_CONF="${SOFTHSM2_CONF:-$STATE_HOME/softhsm2.conf}"
TOKENDIR="${SOFTHSM2_TOKENDIR:-$STATE_HOME/tokens}"
SOFTHSM2_UTIL="${SOFTHSM2_UTIL:-softhsm2-util}"

mkdir -p "$TOKENDIR"
if [[ ! -f "$SOFTHSM2_CONF" ]]; then
    cat >"$SOFTHSM2_CONF" <<EOF
directories.tokendir = $TOKENDIR
objectstore.backend = file
log.level = INFO
EOF
fi
export SOFTHSM2_CONF

if "$SOFTHSM2_UTIL" --show-slots 2>/dev/null | grep -Eq "Label:[[:space:]]*${SLOT_LABEL}[[:space:]]*$"; then
    echo "SoftHSMv2 token '$SLOT_LABEL' already initialized"
else
    "$SOFTHSM2_UTIL" --init-token --free \
        --label "$SLOT_LABEL" \
        --so-pin "$PKCS11_SO_PIN" \
        --pin "$PKCS11_USER_PIN"
    echo "SoftHSMv2 token '$SLOT_LABEL' initialized"
fi

# Export these in every terminal that runs libsofthsm2.so (via pkcs11-smoke or pqc-broker).
echo "export SOFTHSM2_CONF=$SOFTHSM2_CONF"
echo "export PKCS11_MODULE_PATH=${PKCS11_MODULE_PATH:-/usr/lib/softhsm/libsofthsm2.so}"
echo "export PKCS11_SLOT_LABEL=$SLOT_LABEL"
