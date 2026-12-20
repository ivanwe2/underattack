package main

import (
	"context"
	"fmt"
	"io"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// k8sSource finds the Traefik pods through the EndpointSlices of one Service and streams their logs. Its service
// account may only list EndpointSlices and read pod logs in Traefik's namespace (deploy/detector/tailer.yaml): the
// EndpointSlices name the pods without showing their specs, which listing the pods would.
type k8sSource struct {
	client    kubernetes.Interface
	namespace string
	service   string
}

// newK8sSource connects with a kubeconfig file (for a test run from ml-lab) or, if kubeconfig is empty, with the
// pod's service account token, which Kubernetes mounts into every pod that asks for it.
func newK8sSource(kubeconfig, namespace, service string) (*k8sSource, error) {
	var cfg *rest.Config
	var err error
	if kubeconfig != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: %w", err)
	}
	return &k8sSource{client: client, namespace: namespace, service: service}, nil
}

func (s *k8sSource) pods(ctx context.Context) ([]string, error) {
	list, err := s.client.DiscoveryV1().EndpointSlices(s.namespace).List(ctx, metav1.ListOptions{
		LabelSelector: discoveryv1.LabelServiceName + "=" + s.service,
	})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var names []string
	for _, slice := range list.Items {
		for _, ep := range slice.Endpoints {
			if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" || seen[ep.TargetRef.Name] {
				continue
			}
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue // starting or stopping; a stream that runs keeps running until the pod stops
			}
			seen[ep.TargetRef.Name] = true
			names = append(names, ep.TargetRef.Name)
		}
	}
	return names, nil
}

func (s *k8sSource) follow(ctx context.Context, pod string, since time.Time) (io.ReadCloser, error) {
	t := metav1.NewTime(since)
	opts := &corev1.PodLogOptions{Follow: true, Timestamps: true, SinceTime: &t}
	return s.client.CoreV1().Pods(s.namespace).GetLogs(pod, opts).Stream(ctx)
}
