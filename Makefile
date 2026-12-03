GO    ?= go
ENVTEST_K8S_VERSION ?= 1.37.0

.PHONY: test-envtest test-chart

test-envtest: ## Run envtest integration tests (-tags envtest); downloads kube-apiserver binaries into .envtest.
	@mkdir -p .envtest
	$(GO) run sigs.k8s.io/controller-runtime/tools/setup-envtest@release-0.25 use $(ENVTEST_K8S_VERSION) --bin-dir $(CURDIR)/.envtest -p path > .envtest/assets-path
	KUBEBUILDER_ASSETS=$$(cat .envtest/assets-path) $(GO) test -tags envtest ./internal/core/... ./cmd/core/... -count=1

test-chart: ## Assert chart env rendering: sa/gate pin default under mTLS (F5), overrides, plaintext posture.
	@helm template t chart --set tls.existingSecret=core-tls | grep -A1 'name: CORE_CLIENT_IDENTITY' | grep -q 'value: "sa/gate"' \
		|| { echo "FAIL: mTLS install must default the pin to sa/gate"; exit 1; }
	@helm template t chart --set tls.existingSecret=core-tls --set tls.clientIdentity=custom-cn | grep -A1 'name: CORE_CLIENT_IDENTITY' | grep -q 'value: "custom-cn"' \
		|| { echo "FAIL: explicit clientIdentity override ignored"; exit 1; }
	@helm template t chart | grep -q 'name: CORE_CLIENT_IDENTITY' \
		&& { echo "FAIL: plaintext dev must not render a pin (identity demands mTLS at startup)"; exit 1; } || true
	@helm template t chart --set tls.clientIdentity=custom-cn | grep -q 'name: CORE_CLIENT_IDENTITY' \
		|| { echo "FAIL: explicit clientIdentity without mTLS must render (startup fails fast)"; exit 1; }
	@echo "chart template assertions OK"
