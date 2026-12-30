GO    ?= go
ENVTEST_K8S_VERSION ?= 1.37.0

.PHONY: test-envtest test-chart test-contract test-security

test-envtest: ## Run envtest integration tests (-tags envtest); downloads kube-apiserver binaries into .envtest.
	@mkdir -p .envtest
	$(GO) run sigs.k8s.io/controller-runtime/tools/setup-envtest@release-0.25 use $(ENVTEST_K8S_VERSION) --bin-dir $(CURDIR)/.envtest -p path > .envtest/assets-path
	KUBEBUILDER_ASSETS=$$(cat .envtest/assets-path) $(GO) test -tags envtest ./internal/core/... ./cmd/core/... -count=1

test-chart: ## Helm lint + chart render assertions (ConfigMap, HPA, PDB, NetworkPolicy, drain, secret refs).
	bash hack/test-chart.sh

test-contract: ## Route/OpenAPI conformance, openapi-diff vs origin/main, schemathesis when CORE_BASE_URL is set.
	bash hack/test-contract.sh

test-security: ## gosec, govulncheck, semgrep (each skipped with a notice when not installed).
	bash hack/test-security.sh
