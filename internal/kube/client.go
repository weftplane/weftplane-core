package kube

import (
	"encoding/json"
	"fmt"
	"reflect"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// deepCopyObject is a correctness-over-speed DeepCopyObject for the
// gateway's low volume: json round-trip into a fresh zero of the same
// concrete type (panic = programmer error, the k8s deepcopy convention).
func deepCopyObject(in runtime.Object) runtime.Object {
	b, err := json.Marshal(in)
	if err != nil {
		panic(fmt.Sprintf("kube: deep copy marshal: %v", err))
	}
	out, ok := reflect.New(reflect.TypeOf(in).Elem()).Interface().(runtime.Object)
	if !ok {
		panic("kube: deep copy target is not a runtime.Object")
	}
	if err := json.Unmarshal(b, out); err != nil {
		panic(fmt.Sprintf("kube: deep copy unmarshal: %v", err))
	}
	return out
}

// DeepCopyObject implements runtime.Object.
func (r *AgentRelease) DeepCopyObject() runtime.Object { return deepCopyObject(r) }

// DeepCopyObject implements runtime.Object.
func (r *AgentReleaseList) DeepCopyObject() runtime.Object {
	return deepCopyObject(r)
}

// DeepCopyObject implements runtime.Object.
func (d *AgentDefinition) DeepCopyObject() runtime.Object {
	return deepCopyObject(d)
}

// DeepCopyObject implements runtime.Object.
func (d *AgentDefinitionList) DeepCopyObject() runtime.Object {
	return deepCopyObject(d)
}

// ClientConfig resolves in-cluster credentials, falling back to the
// standard kubeconfig chain (KUBECONFIG, ~/.kube/config) for dev/demo.
func ClientConfig() (*rest.Config, error) {
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		rules, &clientcmd.ConfigOverrides{}).ClientConfig()
}

// NewClient builds a controller-runtime client over the frozen scheme.
func NewClient() (client.Client, error) {
	cfg, err := ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("kube: config: %w", err)
	}
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, fmt.Errorf("kube: scheme: %w", err)
	}
	if err := AddToScheme(s); err != nil {
		return nil, fmt.Errorf("kube: scheme: %w", err)
	}
	return client.New(cfg, client.Options{Scheme: s})
}
