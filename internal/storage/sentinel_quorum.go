package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// sentinelQuorum checks independent Sentinel endpoints before a token-family
// mutation. CKQUORUM alone is insufficient: at least a strict majority of the
// configured endpoints must also answer successfully on separate connections.
type sentinelQuorum struct {
	clients  []*redis.Client
	primary  string
	required int
	timeout  time.Duration
}

func newSentinelQuorum(addresses []string, primary, username, password string, timeout time.Duration) *sentinelQuorum {
	check := &sentinelQuorum{
		primary: primary, required: len(addresses)/2 + 1, timeout: timeout,
	}
	for _, address := range addresses {
		check.clients = append(check.clients, redis.NewClient(&redis.Options{
			Addr: address, Username: username, Password: password,
			DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
			MaxRetries: -1,
		}))
	}
	return check
}

func (q *sentinelQuorum) close() {
	for _, client := range q.clients {
		_ = client.Close()
	}
}

func (q *sentinelQuorum) check(ctx context.Context) error {
	if q == nil {
		return nil
	}
	if len(q.clients) == 0 || q.primary == "" {
		return errors.New("missing Sentinel quorum configuration")
	}
	ctx, cancel := context.WithTimeout(ctx, q.timeout)
	defer cancel()
	outcomes := make(chan bool, len(q.clients))
	for _, endpoint := range q.clients {
		go func(client *redis.Client) {
			reply, err := client.Do(ctx, "SENTINEL", "CKQUORUM", q.primary).Text()
			outcomes <- err == nil && strings.HasPrefix(reply, "OK ")
		}(endpoint)
	}
	healthy := 0
	for inspected := 0; inspected < len(q.clients); inspected++ {
		select {
		case ok := <-outcomes:
			if ok {
				healthy++
				if healthy >= q.required {
					return nil
				}
			}
			if healthy+len(q.clients)-inspected-1 < q.required {
				return fmt.Errorf("unavailable Sentinel majority: %d/%d acknowledgments", healthy, q.required)
			}
		case <-ctx.Done():
			return fmt.Errorf("timed out checking Sentinel quorum: %w", ctx.Err())
		}
	}
	return fmt.Errorf("unavailable Sentinel majority: %d/%d", healthy, q.required)
}

// requireSentinelQuorum is deliberately limited to refresh-family mutations.
// Other session state and already issued access-token reads do not participate.
// A successful preflight and postflight cannot fence a partitioned old primary:
// this is a best-effort availability gate, not consensus or a durable lease.
func (s *Store) requireSentinelQuorum(ctx context.Context) error {
	if err := s.quorum.check(ctx); err != nil {
		return fmt.Errorf("unsafe to mutate OAuth family while Sentinel is degraded: %w", err)
	}
	return nil
}
