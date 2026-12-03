package store

// K8sPrincipalsForUser (the reverse mapping) feeds the C6 decide minting:
// only an active user's mappings resolve, deny rows (NULL principal_id)
// never ride the reverse direction, and the result is a set — the handler
// owns ordering and preference.

import (
	"context"
	"slices"
	"testing"
)

func TestK8sPrincipalsForUser(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()

	active := UUIDv7()
	inactive := UUIDv7()
	for _, u := range []struct{ id, status string }{
		{active, "active"}, {inactive, "disabled"},
	} {
		if _, err := st.Pool.Exec(ctx,
			`insert into iam.users (id, issuer, subject, status) values ($1::uuid, $2, $3, $4)`,
			u.id, "https://c6.test", "c6-rev-"+u.id, u.status); err != nil {
			t.Fatal(err)
		}
	}
	ins := func(cluster, principal string, uid *string) {
		t.Helper()
		if uid == nil {
			if _, err := st.Pool.Exec(ctx,
				`insert into iam.k8s_identity_mappings (cluster_name, k8s_principal, principal_id, created_by)
				 values ($1, $2, NULL, $3::uuid)`, cluster, principal, active); err != nil {
				t.Fatal(err)
			}
			return
		}
		if _, err := st.Pool.Exec(ctx,
			`insert into iam.k8s_identity_mappings (cluster_name, k8s_principal, principal_id, created_by)
			 values ($1, $2, $3::uuid, $3::uuid)`, cluster, principal, *uid); err != nil {
			t.Fatal(err)
		}
	}
	ins("c6-a", "k8s:beta-principal", &active)
	ins("c6-a", "k8s:alpha-principal", &active)
	ins("c6-a", "k8s:deny-row", nil)
	ins("c6-b", "k8s:inactive-mapping", &inactive)

	got, err := st.K8sPrincipalsForUser(ctx, active)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if want := []string{"k8s:alpha-principal", "k8s:beta-principal"}; !slices.Equal(got, want) {
		t.Errorf("principals = %v, want exactly %v — deny rows and disabled users excluded", got, want)
	}

	if out, err := st.K8sPrincipalsForUser(ctx, inactive); err != nil || len(out) != 0 {
		t.Errorf("disabled user mapped %v (err %v), want none", out, err)
	}
	if out, err := st.K8sPrincipalsForUser(ctx, UUIDv7()); err != nil || len(out) != 0 {
		t.Errorf("unmapped user mapped %v (err %v), want none", out, err)
	}
}
