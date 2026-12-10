package mgr

import (
	"slices"
	"sync"
	"testing"
	"time"
)

// taskRuns records when a task ran.
type taskRuns struct {
	lock  sync.Mutex
	times []time.Time
}

// run is the task: it records the time it ran.
func (r *taskRuns) run(*WorkerCtx) error {
	r.lock.Lock()
	defer r.lock.Unlock()

	r.times = append(r.times, time.Now())
	return nil
}

// waitTimeout is how long a test waits for the runs of a task: far longer
// than they take, so that it only ends a test whose task does not run.
const waitTimeout = 10 * time.Second

// wait waits until the task ran n times, and returns the times of those
// runs. It fails the test if that takes longer than waitTimeout.
func (r *taskRuns) wait(t *testing.T, n int) []time.Time {
	t.Helper()

	deadline := time.Now().Add(waitTimeout)
	for {
		r.lock.Lock()
		times := slices.Clone(r.times)
		r.lock.Unlock()

		if len(times) >= n {
			return times[:n]
		}
		if time.Now().After(deadline) {
			t.Fatalf("task ran %d times within %s, want %d", len(times), waitTimeout, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// checkDelay checks that the first run came delay after start, give or take
// 10%.
func checkDelay(t *testing.T, start, first time.Time, delay time.Duration) {
	t.Helper()

	if got := first.Sub(start); got < delay*9/10 || got > delay*11/10 {
		t.Errorf("task first ran after %s, want %s", got, delay)
	}
}

// checkRepeats checks that the runs came every interval: none less than 80%
// of it after the one before, and on average at most 150% of it after, which
// leaves the scheduler room under the race detector. The gaps are measured
// between the runs themselves, so that how soon the test notices a run does
// not count.
func checkRepeats(t *testing.T, times []time.Time, interval time.Duration) {
	t.Helper()

	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < interval*8/10 {
			t.Errorf("run %d came %s after the one before, want at least %s", i+1, gap, interval*8/10)
		}
	}
	mean := times[len(times)-1].Sub(times[0]) / time.Duration(len(times)-1)
	if mean > interval*3/2 {
		t.Errorf("task ran every %s on average, want at most %s", mean, interval*3/2)
	}
}

// TestTaskDelay checks that a delayed task runs once its delay passed.
func TestTaskDelay(t *testing.T) {
	t.Parallel()

	m := New("DelayTest")
	runs := &taskRuns{}
	start := time.Now()
	m.NewTask("test", runs.run).Delay(1 * time.Second)

	times := runs.wait(t, 1)
	checkDelay(t, start, times[0], time.Second)
}

// TestTaskRepeat checks that a repeating task runs every interval.
func TestTaskRepeat(t *testing.T) {
	t.Parallel()

	m := New("RepeatTest")
	runs := &taskRuns{}
	m.NewTask("test", runs.run).Repeat(100 * time.Millisecond)

	checkRepeats(t, runs.wait(t, 11), 100*time.Millisecond)
}

// TestTaskDelayAndRepeat checks that a task that is delayed and then set to
// repeat runs once its delay passed, and then every interval.
func TestTaskDelayAndRepeat(t *testing.T) {
	t.Parallel()

	m := New("DelayAndRepeatTest")
	runs := &taskRuns{}
	start := time.Now()
	m.NewTask("test", runs.run).Delay(1 * time.Second).Repeat(100 * time.Millisecond)

	times := runs.wait(t, 11)
	checkDelay(t, start, times[0], time.Second)
	checkRepeats(t, times, 100*time.Millisecond)
}

// TestTaskRepeatAndDelay checks that a task that is set to repeat and then
// delayed runs once its delay passed, and then every interval.
func TestTaskRepeatAndDelay(t *testing.T) {
	t.Parallel()

	m := New("RepeatAndDelayTest")
	runs := &taskRuns{}
	start := time.Now()
	m.NewTask("test", runs.run).Repeat(100 * time.Millisecond).Delay(1 * time.Second)

	times := runs.wait(t, 11)
	checkDelay(t, start, times[0], time.Second)
	checkRepeats(t, times, 100*time.Millisecond)
}
