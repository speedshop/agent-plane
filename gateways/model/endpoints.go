package model

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"

	"gopkg.in/yaml.v3"
)

type endpoints struct {
	inferenceURL string
	readyURL     string
	callbackAddr string
}

func loopbackAddress(raw string) (string, error) {
	addr, err := netip.ParseAddrPort(raw)
	if err != nil || !addr.Addr().Is4() || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return "", errors.New("agentgateway requires IPv4 loopback addresses with nonzero ports")
	}
	return addr.String(), nil
}

func configuredEndpoints(data []byte) (endpoints, error) {
	var cfg struct {
		Config struct {
			Readiness string `yaml:"readinessAddr"`
		}
		Gateways map[string]struct {
			Address string `yaml:"bindAddress"`
			Port    uint16
		}
		LLM struct {
			Gateways []string
			Models   []struct {
				Params struct {
					BaseURL string `yaml:"baseUrl"`
				}
			}
		}
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return endpoints{}, fmt.Errorf("invalid agentgateway configuration: %w", err)
	}
	if len(cfg.LLM.Gateways) != 1 || len(cfg.LLM.Models) == 0 {
		return endpoints{}, errors.New("expected one LLM gateway and at least one model")
	}
	listener := cfg.Gateways[cfg.LLM.Gateways[0]]
	ingress, err := loopbackAddress(fmt.Sprintf("%s:%d", listener.Address, listener.Port))
	if err != nil {
		return endpoints{}, fmt.Errorf("LLM gateway: %w", err)
	}
	ready, err := loopbackAddress(cfg.Config.Readiness)
	if err != nil {
		return endpoints{}, fmt.Errorf("readiness: %w", err)
	}
	var callback string
	for _, model := range cfg.LLM.Models {
		base, err := url.Parse(model.Params.BaseURL)
		if err != nil || base.Scheme != "http" || base.User != nil || base.EscapedPath() != "/v1" || base.RawQuery != "" || base.Fragment != "" {
			return endpoints{}, errors.New("expected HTTP /v1 model callback")
		}
		addr, err := loopbackAddress(base.Host)
		if err != nil {
			return endpoints{}, fmt.Errorf("model callback: %w", err)
		}
		if callback != "" && callback != addr {
			return endpoints{}, errors.New("all models must use the same callback listener")
		}
		callback = addr
	}
	if ingress == ready || ingress == callback || ready == callback {
		return endpoints{}, errors.New("agentgateway listeners must be distinct")
	}
	return endpoints{inferenceURL: "http://" + ingress, readyURL: "http://" + ready + "/healthz/ready", callbackAddr: callback}, nil
}
