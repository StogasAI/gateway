package policy

import (
	"slices"
	"strconv"
	"time"
	_ "time/tzdata"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// Schedule limits requests by the time of the week. A request must fall in a
// period of the allow list, when there is one, and in no period of deny.
type Schedule struct {
	Allow []Window `json:"allow,omitzero"`
	Deny  []Window `json:"deny,omitzero"`

	// allows holds the allow list of each policy, and a request must fall in
	// a period of every one. Periods in several time zones, with their
	// daylight saving rules, have no common form to intersect in.
	allows [][]Window
}

// EffectiveSchedule shows composed schedules: the allow lists that a request
// must each fall in, and the periods that any policy denies.
type EffectiveSchedule struct {
	Allow [][]Window `json:"allow,omitzero"`
	Deny  []Window   `json:"deny,omitzero"`
}

// Window is a weekly period in a time zone, from its start up to its end on
// each of its days.
type Window struct {
	Days     []string `json:"days"`
	Start    string   `json:"start"`
	End      string   `json:"end"`
	TimeZone string   `json:"timeZone"`

	endMinute   int
	location    *time.Location
	startMinute int
	// weekdays are the days by their time.Weekday, whose week starts on Sunday.
	weekdays [7]bool
}

func (s *Schedule) validate() error {
	if s == nil {
		return nil
	}
	// An empty deny list is the neutral value that replaces a default. An
	// empty allow list would refuse every request, which enabled already says.
	if s.Allow == nil && s.Deny == nil {
		return configError(noLists)
	}
	if s.Allow != nil && len(s.Allow) == 0 {
		return setting.At("allow", setting.Empty)
	}
	locations := make(map[string]*time.Location)
	for _, list := range [2]struct {
		name    string
		windows []Window
	}{{"allow", s.Allow}, {"deny", s.Deny}} {
		for index := range list.windows {
			if err := list.windows[index].validate(locations); err != nil {
				return setting.Within(list.name+"."+strconv.Itoa(index), err)
			}
		}
	}
	s.allows = nil
	if s.Allow != nil {
		s.allows = [][]Window{s.Allow}
	}
	return nil
}

// schedule returns the schedule, if any.
func (a *Access) schedule() *Schedule {
	if a == nil {
		return nil
	}
	return a.Schedule
}

// periods counts the periods of the schedule.
func (s *Schedule) periods() int {
	if s == nil {
		return 0
	}
	count := len(s.Deny)
	for _, allow := range s.allows {
		count += len(allow)
	}
	return count
}

// refuses reports whether the schedule refuses a request at now: a deny
// period covers it, or an allow list has no period that does.
func (s *Schedule) refuses(now time.Time) bool {
	if s == nil {
		return false
	}
	covers := func(window Window) bool { return window.covers(now) }
	if slices.ContainsFunc(s.Deny, covers) {
		return true
	}
	for _, allow := range s.allows {
		if !slices.ContainsFunc(allow, covers) {
			return true
		}
	}
	return false
}

// Effective returns the schedule as the effective policy shows it.
func (s *Schedule) Effective() *EffectiveSchedule {
	if s == nil {
		return nil
	}
	return &EffectiveSchedule{Allow: s.allows, Deny: s.Deny}
}

func (w *Window) validate(locations map[string]*time.Location) error {
	if len(w.Days) == 0 {
		return setting.At("days", setting.Empty)
	}
	if err := setting.OneOf(weekdays...).Check(w.Days); err != nil {
		return setting.Within("days", err)
	}
	start, ok := clockMinute(w.Start)
	if !ok {
		return setting.At("start", `Write the time as HH:MM, such as "09:00"`)
	}
	end, ok := clockEndMinute(w.End)
	if !ok {
		return setting.At("end", `Write the time as HH:MM, such as "17:30", or "24:00" for the end of the day`)
	}
	if start >= end {
		return setting.At("end", "Use an end after the start, and split a period that passes midnight into two")
	}
	location := locations[w.TimeZone]
	if location == nil {
		var err error
		if location, err = time.LoadLocation(w.TimeZone); err != nil || !timeZonePattern.MatchString(w.TimeZone) {
			return setting.At("timeZone", "Use UTC or an IANA time zone name such as America/New_York")
		}
		locations[w.TimeZone] = location
	}
	w.startMinute = start
	w.endMinute = end
	w.location = location
	for _, day := range w.Days {
		w.weekdays[(slices.Index(weekdays, day)+1)%len(weekdays)] = true
	}
	return nil
}

// DeniedAt reports whether the schedules of the policies refuse a request at
// now.
func (c *Config) DeniedAt(now time.Time) bool {
	return c != nil && c.Access.schedule().refuses(now)
}

func (w *Window) covers(now time.Time) bool {
	local := now.In(w.location)
	minute := local.Hour()*60 + local.Minute()
	return w.weekdays[local.Weekday()] && minute >= w.startMinute && minute < w.endMinute
}

func clockMinute(value string) (int, bool) {
	parsed, err := time.Parse("15:04", value)
	if err != nil || parsed.Format("15:04") != value {
		return 0, false
	}
	return parsed.Hour()*60 + parsed.Minute(), true
}

func clockEndMinute(value string) (int, bool) {
	if value == "24:00" {
		return 24 * 60, true
	}
	return clockMinute(value)
}

// weekdays are the days as a period names them.
var weekdays = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
