package repository_test

import (
	"sync"
	"testing"
	"time"

	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"gorm.io/gorm"

	"github.com/antinvestor/service-authentication/apps/default/tests"
)

type FedCMRevocationRepositoryTestSuite struct {
	tests.BaseTestSuite
}

func TestFedCMRevocationRepository(t *testing.T) {
	suite.Run(t, new(FedCMRevocationRepositoryTestSuite))
}

// TestMarksOnlyMoveLater: a profile's mark is the latest ever recorded,
// whatever order marks arrive in, concurrently or replayed, and is kept in
// the database across store instances.
func (s *FedCMRevocationRepositoryTestSuite) TestMarksOnlyMoveLater() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		marks := deps.FedCMRevocationRepo
		profileID := util.IDString()
		base := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

		_, found, err := marks.SessionsRevokedBefore(ctx, profileID)
		require.NoError(t, err)
		assert.False(t, found)

		const n = 20
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := range n {
			wg.Go(func() {
				errs <- marks.RevokeSessionsBefore(ctx, profileID, base.Add(time.Duration(i)*time.Second))
			})
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			require.NoError(t, e)
		}
		require.NoError(t, marks.RevokeSessionsBefore(ctx, profileID, base), "replaying an older mark")

		got, found, err := marks.SessionsRevokedBefore(ctx, profileID)
		require.NoError(t, err)
		require.True(t, found)
		assert.True(t, got.Equal(base.Add((n-1)*time.Second)), "the mark is %v", got)

		_, found, err = marks.SessionsRevokedBefore(ctx, util.IDString())
		require.NoError(t, err)
		assert.False(t, found, "another profile has a mark")

		require.Error(t, marks.RevokeSessionsBefore(ctx, "", base))
		require.Error(t, marks.RevokeSessionsBefore(ctx, profileID, time.Time{}))
	})
}

// TestRolloutStatementMatchesTheTable: the statement the rollout runbook
// runs by hand inserts marks the service reads, and keeps a later mark.
func (s *FedCMRevocationRepositoryTestSuite) TestRolloutStatementMatchesTheTable() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		marks := deps.FedCMRevocationRepo
		marked, fresh := util.IDString(), util.IDString()
		later := time.Now().Add(time.Hour).UTC()
		require.NoError(t, marks.RevokeSessionsBefore(ctx, marked, later))

		// One session, as psql runs the runbook: the temp table is its own.
		require.NoError(t, deps.DBPool.DB(ctx, false).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec(`CREATE TEMP TABLE legacy_profiles (profile_id varchar(50) PRIMARY KEY)`).Error; err != nil {
				return err
			}
			if err := tx.Exec(`INSERT INTO legacy_profiles VALUES (?), (?)`, marked, fresh).Error; err != nil {
				return err
			}
			return tx.Exec(rolloutStatement).Error
		}))

		got, found, err := marks.SessionsRevokedBefore(ctx, fresh)
		require.NoError(t, err)
		require.True(t, found)
		assert.WithinDuration(t, time.Now(), got, time.Minute)

		got, found, err = marks.SessionsRevokedBefore(ctx, marked)
		require.NoError(t, err)
		require.True(t, found)
		assert.WithinDuration(t, later, got, time.Millisecond, "the rollout moved a later mark earlier")
	})
}

// rolloutStatement is step 4 of docs/SIGN_IN_VERIFIED_CONTACTS_ROLLOUT.md.
const rolloutStatement = `INSERT INTO fedcm_session_revocations
  (id, profile_id, revoked_before, version, created_at, modified_at,
   tenant_id, partition_id, access_id, created_by, modified_by)
SELECT 'rollout-' || md5(profile_id), profile_id, now(), 1, now(), now(),
       '', '', '', '', ''
FROM legacy_profiles
ON CONFLICT (profile_id) DO UPDATE
  SET revoked_before = GREATEST(fedcm_session_revocations.revoked_before,
                                excluded.revoked_before)`
