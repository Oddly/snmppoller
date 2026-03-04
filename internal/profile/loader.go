package profile

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// DDProfileStore holds all loaded Datadog profiles, indexed for lookup.
type DDProfileStore struct {
	// byFilename maps base filename → parsed profile (for extends resolution).
	byFilename map[string]*DDProfile

	// resolved maps filename → fully-resolved profile (extends merged).
	resolved map[string]*DDProfile
}

// LoadDDProfiles loads all Datadog YAML profiles from dir, resolves extends chains,
// and indexes them by sysObjectID for matching.
func LoadDDProfiles(dir string) (*DDProfileStore, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading profiles dir %s: %w", dir, err)
	}

	store := &DDProfileStore{
		byFilename: make(map[string]*DDProfile),
		resolved:   make(map[string]*DDProfile),
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", entry.Name(), err)
		}

		var p DDProfile
		if err := yaml.Unmarshal(data, &p); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", entry.Name(), err)
		}
		p.Filename = entry.Name()
		store.byFilename[entry.Name()] = &p
	}

	// Resolve all profiles (extends chains).
	for name := range store.byFilename {
		if _, err := store.resolve(name, nil); err != nil {
			return nil, err
		}
	}

	return store, nil
}

// resolve recursively resolves a profile's extends chain.
// visiting tracks the current chain for cycle detection.
func (s *DDProfileStore) resolve(filename string, visiting map[string]bool) (*DDProfile, error) {
	if r, ok := s.resolved[filename]; ok {
		return r, nil
	}

	p, ok := s.byFilename[filename]
	if !ok {
		return nil, fmt.Errorf("profile %q not found (referenced in extends)", filename)
	}

	if visiting == nil {
		visiting = make(map[string]bool)
	}
	if visiting[filename] {
		return nil, fmt.Errorf("cycle detected in extends chain: %s", filename)
	}
	visiting[filename] = true

	// Start with a copy of the current profile as the base.
	merged := &DDProfile{
		Filename:    p.Filename,
		SysObjectID: p.SysObjectID,
		Device:      p.Device,
	}

	// Resolve and merge each parent profile (depth-first).
	for _, parent := range p.Extends {
		parentResolved, err := s.resolve(parent, visiting)
		if err != nil {
			return nil, fmt.Errorf("resolving %s extends %s: %w", filename, parent, err)
		}
		mergeInto(merged, parentResolved)
		merged.Metadata = mergeMetadata(merged.Metadata, parentResolved.Metadata)
	}

	// Apply the current profile's own definitions on top.
	mergeInto(merged, p)
	merged.Metadata = mergeMetadata(merged.Metadata, p.Metadata)

	// Preserve device info from child.
	if p.Device.Vendor != "" {
		merged.Device = p.Device
	}

	// Deduplicate table metrics that share the same (MIB, table OID).
	// This happens when multiple parent profiles walk the same table with
	// different symbol names (e.g. hrStorageSize vs memory.total for the same OID).
	merged.Metrics = deduplicateTableMetrics(merged.Metrics)

	delete(visiting, filename)
	s.resolved[filename] = merged
	return merged, nil
}

// mergeInto appends src's metrics, metric_tags into dst.
func mergeInto(dst, src *DDProfile) {
	dst.Metrics = append(dst.Metrics, src.Metrics...)
	dst.MetricTags = append(dst.MetricTags, src.MetricTags...)
}

// mergeMetadata merges parent and child metadata. Child fields override parent fields.
func mergeMetadata(parent, child DDMetadata) DDMetadata {
	result := DDMetadata{}

	result.Device = mergeMetadataResource(parent.Device, child.Device)
	result.Interface = mergeMetadataResource(parent.Interface, child.Interface)

	return result
}

func mergeMetadataResource(parent, child *DDMetadataResource) *DDMetadataResource {
	if parent == nil && child == nil {
		return nil
	}
	if parent == nil {
		return child
	}
	if child == nil {
		return parent
	}

	merged := &DDMetadataResource{
		Fields: make(map[string]DDMetadataField),
		IDTags: child.IDTags,
	}
	if len(merged.IDTags) == 0 {
		merged.IDTags = parent.IDTags
	}

	maps.Copy(merged.Fields, parent.Fields)
	maps.Copy(merged.Fields, child.Fields)
	return merged
}

// deduplicateTableMetrics merges DDMetricConfigs that walk the same table
// (matching MIB + table OID). Symbols are deduped by OID (first name wins),
// metric_tags are deduped by tag name (first definition wins). Scalars are
// left untouched.
func deduplicateTableMetrics(metrics []DDMetricConfig) []DDMetricConfig {
	type tableKey struct{ MIB, TableOID string }

	// Track first-seen order and group table metrics.
	seen := map[tableKey]int{} // key → index in result
	var result []DDMetricConfig

	for _, mc := range metrics {
		if mc.Table == nil {
			result = append(result, mc)
			continue
		}

		key := tableKey{mc.MIB, mc.Table.OID}
		if idx, ok := seen[key]; ok {
			// Merge into existing entry.
			dst := &result[idx]

			// Deduplicate symbols by OID.
			existingOIDs := map[string]bool{}
			for _, s := range dst.Symbols {
				existingOIDs[s.OID] = true
			}
			for _, s := range mc.Symbols {
				if !existingOIDs[s.OID] {
					dst.Symbols = append(dst.Symbols, s)
					existingOIDs[s.OID] = true
				}
			}

			// Deduplicate metric_tags by tag name.
			existingTags := map[string]bool{}
			for _, t := range dst.MetricTags {
				existingTags[t.Tag] = true
			}
			for _, t := range mc.MetricTags {
				if !existingTags[t.Tag] {
					dst.MetricTags = append(dst.MetricTags, t)
					existingTags[t.Tag] = true
				}
			}
		} else {
			seen[key] = len(result)
			result = append(result, mc)
		}
	}

	return result
}

// Profiles returns all resolved profiles that have at least one sysObjectID.
func (s *DDProfileStore) Profiles() []*DDProfile {
	var result []*DDProfile
	for _, p := range s.resolved {
		if len(p.SysObjectID) > 0 {
			result = append(result, p)
		}
	}
	return result
}

// Get returns the resolved profile for a given filename.
func (s *DDProfileStore) Get(filename string) *DDProfile {
	return s.resolved[filename]
}
