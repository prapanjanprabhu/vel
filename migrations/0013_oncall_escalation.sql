-- 0013_oncall_escalation: one rotation per schedule, personal contact channels, escalation state.

-- v1 models a schedule as one rotation plus overrides (layers can come later).
CREATE UNIQUE INDEX oncall_rotations_one_per_schedule ON oncall_rotations (schedule_id);

-- People are paged through channels they have attached to themselves (each already verified by the code flow of
-- Step 8). Vel never pages an account e-mail address: those are not verified.
CREATE TABLE user_contact_channels (
  tenant_id  uuid NOT NULL,
  user_id    uuid NOT NULL,
  channel_id uuid NOT NULL,
  position   int  NOT NULL DEFAULT 0 CHECK (position >= 0),
  PRIMARY KEY (user_id, channel_id),
  FOREIGN KEY (tenant_id, user_id)    REFERENCES memberships (tenant_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, channel_id) REFERENCES alert_channels (tenant_id, id) ON DELETE CASCADE
);
SELECT vel_secure_table('user_contact_channels', 'SELECT, INSERT, UPDATE, DELETE', 'SELECT');

-- Progress of an escalation policy for one incident. Created by the alert fan-out when an incident opens and a
-- route points at a policy; advanced by the escalation engine until someone acknowledges.
CREATE TABLE incident_escalations (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL,
  incident_id uuid NOT NULL,
  policy_id   uuid NOT NULL,
  step_no     int  NOT NULL DEFAULT 0 CHECK (step_no >= 0),   -- last step executed (0 = none yet)
  state       text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'acknowledged', 'resolved', 'exhausted')),
  next_at     timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (incident_id, policy_id),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, policy_id)   REFERENCES escalation_policies (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX incident_escalations_due_idx ON incident_escalations (next_at) WHERE state = 'active';
SELECT vel_secure_table('incident_escalations', 'SELECT', 'SELECT, INSERT, UPDATE');

-- Signed acknowledge/resolve links are written and redeemed by the system role only (public, unauthenticated
-- endpoint); the table already exists from 0004. Make sure single use and expiry are enforced in SQL too.
ALTER TABLE signed_links ADD CONSTRAINT signed_links_expiry_sane CHECK (expires_at > created_at AND expires_at <= created_at + interval '7 days');
CREATE INDEX signed_links_expiry_idx ON signed_links (expires_at);
