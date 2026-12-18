// SPDX-License-Identifier: Apache-2.0

package ovsdbclient

import "context"

// SelectMulti is SelectMultiContext without a deadline; tests only.
func (c *Client) SelectMulti(database string, ops map[string]map[string]any) (map[string][]Row, error) {
	return c.SelectMultiContext(context.Background(), database, ops)
}
