// SPDX-License-Identifier: PROPRIETARY
// Copyright (c) 2026 ForTunnels

package config

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strconv"

	"gopkg.in/yaml.v3"
)

func parseConfigDocument(data []byte) (*yaml.Node, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
		return &doc, nil
	} else if err != nil {
		return nil, errParseFileConfig
	}
	if err := decoder.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return nil, errParseFileConfig
	}
	return &doc, nil
}

func marshalConfigAuthtoken(doc *yaml.Node, token string) ([]byte, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	if doc != nil && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
		root = doc.Content[0]
	}
	var fields map[string]yaml.Node
	if err := root.Decode(&fields); err != nil {
		return nil, errParseFileConfig
	}
	agent := fields["agent"]
	if agent.Kind == yaml.AliasNode {
		agent = *agent.Alias
	}
	if agent.Kind != yaml.MappingNode {
		agent = yaml.Node{Kind: yaml.MappingNode}
	}
	agent.Anchor = ""
	agent.Content = slices.Clone(agent.Content)
	setConfigNode(&agent, "authtoken", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token})
	setConfigNode(root, "version", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(fileConfigVersion)})
	setConfigNode(root, "agent", &agent)
	return yaml.Marshal(restoreConfigAnchors(root, map[string]*yaml.Node{}))
}

func setConfigNode(mapping *yaml.Node, field string, value *yaml.Node) {
	for i := 0; i < len(mapping.Content); i += 2 {
		key := mapping.Content[i]
		if key.Kind == yaml.AliasNode {
			key = key.Alias
		}
		if key.Value == field {
			mapping.Content[i+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field}, value)
}

// Keep aliases meaningful if a replaced field was their anchor. The first
// remaining reference carries the original definition, including its value.
func restoreConfigAnchors(node *yaml.Node, emitted map[string]*yaml.Node) *yaml.Node {
	if node.Kind == yaml.AliasNode {
		if emitted[node.Value] == node.Alias {
			return node
		}
		return restoreConfigAnchors(node.Alias, emitted)
	}
	if node.Anchor != "" {
		if emitted[node.Anchor] == node {
			return &yaml.Node{Kind: yaml.AliasNode, Value: node.Anchor, Alias: node}
		}
		emitted[node.Anchor] = node
	}
	// Shared subtrees must retain their original pointers for later aliases.
	content := slices.Clone(node.Content)
	for i, child := range content {
		content[i] = restoreConfigAnchors(child, emitted)
	}
	replacement := *node
	replacement.Content = content
	return &replacement
}
