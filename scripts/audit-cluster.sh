#!/bin/bash
# EKS Security Posture Audit Script
# Checks cluster against common security misconfigurations

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

check() {
  local desc="$1"
  local result="$2"
  if [ "$result" = "PASS" ]; then
    echo -e "${GREEN}[PASS]${NC} $desc"
    ((PASS++))
  elif [ "$result" = "FAIL" ]; then
    echo -e "${RED}[FAIL]${NC} $desc"
    ((FAIL++))
  else
    echo -e "${YELLOW}[WARN]${NC} $desc"
    ((WARN++))
  fi
}

echo "=========================================="
echo "  EKS Security Posture Audit"
echo "  $(date)"
echo "=========================================="
echo ""

# Check for privileged containers
PRIV=$(kubectl get pods -A -o json | jq '[.items[].spec.containers[] | select(.securityContext.privileged==true)] | length')
if [ "$PRIV" -eq 0 ]; then
  check "No privileged containers running" "PASS"
else
  check "Found $PRIV privileged containers" "FAIL"
fi

# Check for containers running as root
ROOT=$(kubectl get pods -A -o json | jq '[.items[].spec.containers[] | select(.securityContext.runAsNonRoot!=true)] | length')
if [ "$ROOT" -eq 0 ]; then
  check "All containers run as non-root" "PASS"
else
  check "Found $ROOT containers not enforcing non-root" "WARN"
fi

# Check for pods without resource limits
NO_LIMITS=$(kubectl get pods -A -o json | jq '[.items[].spec.containers[] | select(.resources.limits==null)] | length')
if [ "$NO_LIMITS" -eq 0 ]; then
  check "All containers have resource limits" "PASS"
else
  check "Found $NO_LIMITS containers without resource limits" "FAIL"
fi

# Check for default service account usage
DEFAULT_SA=$(kubectl get pods -A -o json | jq '[.items[] | select(.spec.serviceAccountName=="default" or .spec.serviceAccountName==null)] | length')
if [ "$DEFAULT_SA" -eq 0 ]; then
  check "No pods using default service account" "PASS"
else
  check "Found $DEFAULT_SA pods using default service account" "WARN"
fi

# Check for network policies
NAMESPACES=$(kubectl get ns --no-headers | wc -l)
NS_WITH_NETPOL=$(kubectl get networkpolicies -A --no-headers 2>/dev/null | awk '{print $1}' | sort -u | wc -l)
if [ "$NS_WITH_NETPOL" -ge "$((NAMESPACES / 2))" ]; then
  check "Network policies present in $NS_WITH_NETPOL/$NAMESPACES namespaces" "PASS"
else
  check "Network policies only in $NS_WITH_NETPOL/$NAMESPACES namespaces" "WARN"
fi

# Check for latest tag usage
LATEST=$(kubectl get pods -A -o json | jq '[.items[].spec.containers[] | select(.image | endswith(":latest") or (contains(":") | not))] | length')
if [ "$LATEST" -eq 0 ]; then
  check "No containers using :latest tag" "PASS"
else
  check "Found $LATEST containers using :latest or untagged images" "FAIL"
fi

# Check PSS labels on namespaces
PSS_NS=$(kubectl get ns -l pod-security.kubernetes.io/enforce --no-headers 2>/dev/null | wc -l)
if [ "$PSS_NS" -gt 0 ]; then
  check "Pod Security Standards enforced on $PSS_NS namespaces" "PASS"
else
  check "No namespaces have Pod Security Standards enforced" "WARN"
fi

echo ""
echo "=========================================="
echo "  Results: ${GREEN}$PASS PASS${NC} | ${RED}$FAIL FAIL${NC} | ${YELLOW}$WARN WARN${NC}"
echo "=========================================="
