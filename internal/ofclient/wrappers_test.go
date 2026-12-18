// SPDX-License-Identifier: Apache-2.0

package ofclient

import "context"

// Non-ctx convenience wrappers used only by tests; the production scrape
// path always carries the scrape-budget context.

// OpenSession is OpenSessionContext without a deadline; tests only.
func OpenSession(sockPath string) (*Session, error) {
	return OpenSessionContext(context.Background(), sockPath)
}

// DumpFlows dumps one flow table's stats; tests only.
func (s *Session) DumpFlows(table uint8) ([]FlowStat, error) {
	return s.DumpFlowsContext(context.Background(), table)
}

// DumpAggregateStats fetches the aggregate; tests only.
func (s *Session) DumpAggregateStats() (AggregateStat, error) {
	return s.DumpAggregateStatsContext(context.Background())
}

// DumpPortStats fetches per-port counters; tests only.
func (s *Session) DumpPortStats() ([]PortStat, error) {
	return s.DumpPortStatsContext(context.Background())
}

// DumpTableStats fetches per-table occupancy; tests only.
func (s *Session) DumpTableStats() ([]TableStat, error) {
	return s.DumpTableStatsContext(context.Background())
}
