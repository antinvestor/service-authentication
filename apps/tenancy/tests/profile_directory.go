// Copyright 2023-2026 Ant Investor Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tests

import (
	"context"
	"errors"
	"sync"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/pitabwire/util"
)

// ProfileDirectory is an in-memory business.ProfileTypeLookup, business.ProfileContactLookup and
// business.BotProfileEnsurer standing in for
// the profile service at the tenancy service boundary.
type ProfileDirectory struct {
	mu       sync.RWMutex
	profiles map[string]profilev1.ProfileType
	contacts map[string]string
	created  map[string]map[string]any
	ensured  map[string]int
	failWith error
	// ensureFailWith makes EnsureBotProfile return the error for that id.
	ensureFailWith map[string]error
}

func NewProfileDirectory() *ProfileDirectory {
	return &ProfileDirectory{
		profiles: map[string]profilev1.ProfileType{},
		contacts: map[string]string{},
		created:  map[string]map[string]any{},
		ensured:  map[string]int{},

		ensureFailWith: map[string]error{},
	}
}

// Add registers a profile of the given type and returns its id.
func (d *ProfileDirectory) Add(profileType profilev1.ProfileType) string {
	id := util.IDString()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.profiles[id] = profileType
	return id
}

// Set registers a profile under a known id.
func (d *ProfileDirectory) Set(id string, profileType profilev1.ProfileType) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.profiles[id] = profileType
}

// FailWith makes every lookup return err until reset with nil.
func (d *ProfileDirectory) FailWith(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failWith = err
}

func (d *ProfileDirectory) ProfileType(_ context.Context, profileID string) (profilev1.ProfileType, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.failWith != nil {
		return 0, d.failWith
	}
	profileType, ok := d.profiles[profileID]
	if !ok {
		return 0, business.ErrProfileNotFound
	}
	return profileType, nil
}

// AddContact registers a person profile holding contact and returns its id.
func (d *ProfileDirectory) AddContact(contact string) string {
	id := d.Add(profilev1.ProfileType_PERSON)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.contacts[contact] = id
	return id
}

func (d *ProfileDirectory) ProfileIDByContact(_ context.Context, contact string) (string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.failWith != nil {
		return "", d.failWith
	}
	id, ok := d.contacts[contact]
	if !ok {
		return "", business.ErrProfileNotFound
	}
	return id, nil
}

// CreatePersonWithContact registers a new person profile holding contact,
// recording the properties it was created with.
func (d *ProfileDirectory) CreatePersonWithContact(
	_ context.Context, contact string, properties map[string]any,
) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failWith != nil {
		return "", d.failWith
	}
	id := util.IDString()
	d.profiles[id] = profilev1.ProfileType_PERSON
	d.contacts[contact] = id
	d.created[id] = properties
	return id, nil
}

// CreatedWith returns the properties a profile was created with through
// CreatePersonWithContact, and whether it was created that way.
func (d *ProfileDirectory) CreatedWith(profileID string) (map[string]any, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	properties, ok := d.created[profileID]
	return properties, ok
}

// EnsureBotProfile creates a bot profile under profileID when none exists, as
// the profile service's EnsureBotProfile does, and refuses an id held by a
// profile of another type.
func (d *ProfileDirectory) EnsureBotProfile(_ context.Context, profileID, _, _ string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ensured[profileID]++
	if err := d.ensureFailWith[profileID]; err != nil {
		return false, err
	}
	if d.failWith != nil {
		return false, d.failWith
	}
	profileType, ok := d.profiles[profileID]
	if !ok {
		d.profiles[profileID] = profilev1.ProfileType_BOT
		return true, nil
	}
	if profileType != profilev1.ProfileType_BOT {
		return false, ErrNotABotProfile
	}
	return false, nil
}

// FailEnsureWith makes EnsureBotProfile return err for profileID (nil resets).
func (d *ProfileDirectory) FailEnsureWith(profileID string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err == nil {
		delete(d.ensureFailWith, profileID)
		return
	}
	d.ensureFailWith[profileID] = err
}

// EnsureCalls reports how many times EnsureBotProfile was called for profileID.
func (d *ProfileDirectory) EnsureCalls(profileID string) int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.ensured[profileID]
}

// Remove forgets a profile, as if the profile service had none under id.
func (d *ProfileDirectory) Remove(profileID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.profiles, profileID)
}

// ErrNotABotProfile is EnsureBotProfile's refusal of an id held by a profile
// that is not a bot.
var ErrNotABotProfile = errors.New("profile id is held by a profile that is not a bot")
