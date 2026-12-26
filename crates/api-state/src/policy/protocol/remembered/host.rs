use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: String,
    authority: String,
    enrollment_id: String,
    peer_guid: String,
    peer_id: String,
    nonce: String,
    issued_at: i64,
    challenge: Option<String>,
    session_id: Option<String>,
    mode: Option<String>,
    scope: Option<String>,
    source: Option<String>,
    password_epoch: Option<i64>,
    access_generation: Option<i64>,
    reset_generation: i64,
    personal_generation: i64,
    management_id: Option<String>,
    proof: Option<ControllerProof>,
    account_grant: Option<Signed>,
    decision: Option<Signed>,
    receipt: Option<Signed>,
}

struct Admission<'a> {
    request: &'a Request,
    signer: &'a Signer,
    host: &'a LiveHost,
    time: i64,
    id: Option<String>,
    nonce: String,
    expires: i64,
    renew: i64,
    managed: Option<managed::ManagedGrant>,
}

impl PolicyStore<'_> {
    pub async fn remember_host(&self, signer: &Signer, request: Signed) -> Result<(bool, Signed)> {
        let (bytes, signature) = request.decode(65536)?;
        let hash = sha256_hex(&bytes);
        match self.authorize(signer, &bytes, &signature, &hash).await {
            Ok(signed) => Ok((true, signed)),
            Err(PolicyError::Storage(e)) => Err(PolicyError::Storage(e)),
            Err(PolicyError::Unavailable) => Err(PolicyError::Unavailable),
            Err(_) => Ok((
                false,
                Signed::sign(
                    signer,
                    &prefix("denial"),
                    &json!({"authority":signer.authority,"request_hash":hash,"issued_at":now()?}),
                )?,
            )),
        }
    }

    async fn authorize(
        &self,
        signer: &Signer,
        bytes: &[u8],
        signature: &sign::Signature,
        hash: &str,
    ) -> Result<Signed> {
        let r: Request = decode(bytes)?;
        require(
            r.authority == signer.authority
                && Token::from_str(&r.nonce).is_ok()
                && r.reset_generation >= 0
                && r.personal_generation >= 0,
        )?;
        let managed_id = r.management_id.as_deref().filter(|_| {
            r.source.as_deref() == Some("managed")
                && (r.operation == "renew" || r.account_grant.is_some())
        });
        let managed = match managed_id {
            Some(id) => Some((id, self.db.session_lifetime_hours().await)),
            None => None,
        };
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let host = live_host(&mut tx, signer, &r.enrollment_id).await?;
        let time = now()?;
        let pk = sign::PublicKey::from_slice(&host.peer_pk).ok_or(PolicyError::Forbidden)?;
        require(
            host.peer_guid == uuid(&r.peer_guid)?
                && host.peer_id == r.peer_id
                && time.abs_diff(r.issued_at) <= SIGNED_REQUEST_WINDOW as u64
                && sign::verify_detached(signature, &signed_bytes(&prefix("host"), bytes), &pk),
        )?;
        sqlx::query("DELETE FROM remember_spent WHERE expires_at<?")
            .bind(time)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM remember_session WHERE expires_at<=?")
            .bind(time)
            .execute(&mut *tx)
            .await?;
        consume(
            &mut tx,
            &format!("host:{}:{}", r.peer_guid, r.nonce),
            time + HOST_REPLAY_RETENTION,
        )
        .await?;
        let mut a = Admission {
            request: &r,
            signer,
            host: &host,
            time,
            id: r.management_id.clone(),
            nonce: nonce(),
            expires: time + FRESH,
            renew: time + 300,
            managed: if let Some((id, lifetime)) = managed {
                managed::ManagedGrant::load(
                    &mut tx,
                    &host,
                    &r.enrollment_id,
                    id,
                    r.reset_generation,
                    lifetime,
                    time,
                )
                .await?
            } else {
                None
            },
        };
        if r.operation == "reset" {
            a.reset(&mut tx).await?;
        } else {
            a.validate_session()?;
            match r.operation.as_str() {
                "check" | "admit" => a.login(&mut tx).await?,
                "register" => a.register(&mut tx).await?,
                "renew" => a.renew(&mut tx).await?,
                _ => return Err(PolicyError::Forbidden),
            }
        }
        require(a.expires > time)?;
        let decision = Signed::sign(
            signer,
            &prefix("decision"),
            &json!({
                "operation":r.operation,"authority":r.authority,"enrollment_id":r.enrollment_id,
                "peer_guid":r.peer_guid,"request_hash":hash,"nonce":a.nonce,"session_id":r.session_id,
                "mode":r.mode,"scope":r.scope,"source":r.source,"password_epoch":r.password_epoch,
                "access_generation":r.access_generation,"reset_generation":r.reset_generation,
                "personal_generation":r.personal_generation,"management_id":a.id,"issued_at":time,
                "expires_at":a.expires,"renew_until":a.renew
            }),
        )?;
        tx.commit().await?;
        Ok(decision)
    }
}

impl Admission<'_> {
    fn matches_manual_password(&self) -> bool {
        let r = self.request;
        // The host may have installed the offered password before its acknowledgment was lost.
        matches!(r.operation.as_str(), "check" | "admit")
            && r.proof.is_none()
            && r.management_id.is_none()
            && r.account_grant.is_none()
            && r.password_epoch.is_some()
            && (r.password_epoch == self.host.confirmed_epoch
                || r.password_epoch == self.host.offered_epoch)
    }

    fn validate_session(&mut self) -> Result<()> {
        let r = self.request;
        fields(
            r.mode.as_deref().unwrap_or_default(),
            r.scope.as_deref().unwrap_or_default(),
            r.session_id.as_deref().unwrap_or_default(),
        )?;
        let challenge = r.challenge.as_deref().ok_or(PolicyError::Forbidden)?;
        Offer::parse(challenge, self.signer)?.matches(self.host, &r.enrollment_id)?;
        require(r.access_generation.is_some_and(|n| n >= 0))?;
        match r.source.as_deref() {
            Some("managed") => {
                require(r.access_generation == Some(self.host.access_generation))?;
                if self.host.managed_enabled {
                    self.expires = self.expires.min(self.host.lease_expires_at);
                    self.renew = self.renew.min(self.host.lease_expires_at);
                } else {
                    require(self.matches_manual_password())?;
                }
            }
            Some("personal") => require(r.password_epoch.is_none())?,
            _ => return Err(PolicyError::Forbidden),
        }
        Ok(())
    }

    async fn reset(&self, conn: &mut SqliteConnection) -> Result<()> {
        let r = self.request;
        require(
            r.challenge.is_none()
                && r.session_id.is_none()
                && r.mode.is_none()
                && r.scope.is_none()
                && r.source.is_none()
                && r.management_id.is_none()
                && r.proof.is_none()
                && r.account_grant.is_none()
                && r.decision.is_none()
                && r.receipt.is_none()
                && r.password_epoch.is_none()
                && r.access_generation.is_none(),
        )?;
        let n = sqlx::query("INSERT INTO remember_reset VALUES (?,?,?) ON CONFLICT(peer_guid)
            DO UPDATE SET reset_generation=excluded.reset_generation, personal_generation=excluded.personal_generation
            WHERE excluded.reset_generation>=reset_generation AND excluded.personal_generation>=personal_generation")
            .bind(&self.host.peer_guid).bind(r.reset_generation).bind(r.personal_generation)
            .execute(&mut *conn).await?.rows_affected();
        require(n == 1)?;
        let managed =
            sqlx::query("DELETE FROM remember_managed WHERE peer_guid=? AND reset_generation<?")
                .bind(&self.host.peer_guid)
                .bind(r.reset_generation)
                .execute(&mut *conn)
                .await?
                .rows_affected();
        let count = managed + sqlx::query("UPDATE remember_token SET revoked_at=?, account_box=NULL
            WHERE peer_guid=? AND revoked_at IS NULL AND (reset_generation<? OR (source='personal' AND personal_generation<?))")
            .bind(self.time).bind(&self.host.peer_guid).bind(r.reset_generation).bind(r.personal_generation)
            .execute(&mut *conn).await?.rows_affected();
        if count > 0 {
            record(
                conn,
                &r.peer_id,
                "remember_reset",
                "host",
                &r.peer_guid,
                count as usize,
            )
            .await?;
        }
        Ok(())
    }

    fn previous(&self, operations: &[&str]) -> Result<Value> {
        let r = self.request;
        let d: Value = verify(
            r.decision.as_ref().ok_or(PolicyError::Forbidden)?,
            "decision",
            &self.signer.public,
        )?;
        require(
            d["operation"]
                .as_str()
                .is_some_and(|op| operations.contains(&op))
                && d["authority"] == r.authority
                && d["enrollment_id"] == r.enrollment_id
                && d["peer_guid"] == r.peer_guid
                && d["session_id"] == json!(r.session_id)
                && d["mode"] == json!(r.mode)
                && d["scope"] == json!(r.scope)
                && d["source"] == json!(r.source),
        )?;
        Ok(d)
    }

    fn binding(&self, check: bool) -> Result<String> {
        let r = self.request;
        let login = check.then(|| {
            (
                r.proof.as_ref().map(|p| &p.attempt.payload),
                &r.account_grant,
                r.password_epoch,
                r.access_generation,
                r.reset_generation,
                r.personal_generation,
            )
        });
        Ok(sha256_hex(&serde_json::to_vec(&(
            &r.enrollment_id,
            &r.peer_guid,
            &r.challenge,
            &r.session_id,
            &r.mode,
            &r.scope,
            &r.source,
            login,
        ))?))
    }

    async fn session(
        &self,
        conn: &mut SqliteConnection,
        prior: Option<&Value>,
        check: bool,
        token: Option<&str>,
    ) -> Result<()> {
        let managed_id = self
            .managed
            .as_ref()
            .and_then(|_| token.map(|id| format!("managed:{id}")));
        let token = managed_id.as_deref().or(token);
        if let Some(d) = prior {
            let nonce = d["nonce"].as_str().ok_or(PolicyError::Forbidden)?;
            let rows = sqlx::query(
                "DELETE FROM remember_session
                 WHERE nonce=? AND binding=? AND token_id IS ? AND expires_at>?",
            )
            .bind(nonce)
            .bind(self.binding(check)?)
            .bind(token)
            .bind(self.time)
            .execute(&mut *conn)
            .await?
            .rows_affected();
            require(rows == 1)?;
        }
        let checking = self.request.operation == "check";
        if self.managed.is_some() && !checking {
            let updated =
                sqlx::query("UPDATE remember_managed SET expires_at=? WHERE management_id=?")
                    .bind(self.renew)
                    .bind(&self.id)
                    .execute(&mut *conn)
                    .await?;
            require(updated.rows_affected() == 1)?;
        }
        sqlx::query("INSERT INTO remember_session VALUES (?,?,?,?)")
            .bind(&self.nonce)
            .bind(self.binding(checking)?)
            .bind(token)
            .bind(if checking { self.expires } else { self.renew })
            .execute(conn)
            .await?;
        Ok(())
    }

    async fn generation(&self, conn: &mut SqliteConnection) -> Result<()> {
        let r = self.request;
        let (reset, personal): (i64, i64) = sqlx::query_as(
            "SELECT reset_generation,personal_generation FROM remember_reset WHERE peer_guid=?",
        )
        .bind(&self.host.peer_guid)
        .fetch_optional(conn)
        .await?
        .unwrap_or_default();
        require(
            r.reset_generation == reset
                && (r.source.as_deref() != Some("personal") || r.personal_generation == personal),
        )
    }

    async fn token(&mut self, conn: &mut SqliteConnection, id: &str) -> Result<Stored> {
        let r = self.request;
        self.generation(conn).await?;
        let t = Stored::load(conn, id, self.host, &r.enrollment_id, self.time).await?;
        require(
            Some(&t.source) == r.source.as_ref()
                && Some(&t.mode) == r.mode.as_ref()
                && Some(&t.scope) == r.scope.as_ref()
                && t.reset_generation == r.reset_generation
                && (t.source != "personal" || t.personal_generation == r.personal_generation),
        )?;
        t.usable(self.signer)?;
        let expiry = if r.operation == "admit" {
            (t.issued_at.ok_or(PolicyError::Forbidden)? + 30 * DAY).min(self.time + 7 * DAY)
        } else {
            t.expires_at
        };
        self.expires = self.expires.min(expiry);
        self.renew = self.renew.min(expiry);
        Ok(t)
    }

    async fn renew(&mut self, conn: &mut SqliteConnection) -> Result<()> {
        let r = self.request;
        require(
            r.proof.is_none()
                && r.account_grant.is_none()
                && r.receipt.is_none()
                && r.password_epoch.is_none(),
        )?;
        let prior = self.previous(&["admit", "renew"])?;
        require(prior["renew_until"].as_i64().is_some_and(|n| n > self.time))?;
        if self.managed.is_some() {
            self.generation(conn).await?;
        } else if let Some(id) = r.management_id.as_deref() {
            self.token(conn, id).await?;
            sqlx::query("UPDATE remember_token SET last_sync=? WHERE management_id=?")
                .bind(self.time)
                .bind(id)
                .execute(&mut *conn)
                .await?;
        }
        self.session(conn, Some(&prior), false, r.management_id.as_deref())
            .await
    }

    async fn controller(&self, conn: &mut SqliteConnection) -> Result<Controller> {
        let r = self.request;
        let c = r
            .proof
            .as_ref()
            .ok_or(PolicyError::Forbidden)?
            .authenticate(conn)
            .await?;
        self.validate_attempt(&c.attempt)?;
        Ok(c)
    }

    fn validate_attempt(&self, a: &Attempt) -> Result<()> {
        let r = self.request;
        require(
            Some(&a.challenge) == r.challenge.as_ref()
                && Some(&a.session_id) == r.session_id.as_ref()
                && Some(&a.mode) == r.mode.as_ref()
                && Some(&a.scope) == r.scope.as_ref()
                && (a.destination == "account") == r.account_grant.is_some(),
        )
    }

    async fn managed_login(
        &mut self,
        conn: &mut SqliteConnection,
        prior: Option<&Value>,
    ) -> Result<()> {
        let r = self.request;
        let row = self.managed.as_ref().ok_or(PolicyError::Forbidden)?;
        let (attempt, digest) = managed::attempt(r.proof.as_ref().ok_or(PolicyError::Forbidden)?)?;
        self.validate_attempt(&attempt)?;
        self.generation(conn).await?;
        let grant: Grant = verify(
            r.account_grant.as_ref().ok_or(PolicyError::Forbidden)?,
            "grant",
            &self.signer.public,
        )?;
        require(
            r.password_epoch.is_none()
                && grant.authority == r.authority
                && grant.expires_at > self.time
                && grant.management_id == r.management_id
                && grant.source == r.source
                && grant.attempt_hash == digest
                && row.attempt_hash == digest
                && uuid(&grant.user_guid)? == row.user_guid,
        )?;
        if prior.is_none() {
            consume(conn, &format!("grant:{}", grant.nonce), grant.expires_at).await?;
            self.expires = self.expires.min(grant.expires_at);
        } else {
            record(
                conn,
                &grant.user_guid,
                "managed_admit",
                "host",
                &r.peer_guid,
                1,
            )
            .await?;
        }
        self.session(conn, prior, true, r.management_id.as_deref())
            .await
    }

    async fn login(&mut self, conn: &mut SqliteConnection) -> Result<()> {
        let r = self.request;
        require(r.receipt.is_none())?;
        let check = r.operation == "check";
        let prior = if check {
            require(r.decision.is_none())?;
            consume(
                conn,
                &sha256_hex(r.challenge.as_deref().unwrap_or_default().as_bytes()),
                self.time + HOST_REPLAY_RETENTION,
            )
            .await?;
            None
        } else {
            let d = self.previous(&["check"])?;
            require(
                d["management_id"] == json!(r.management_id)
                    && d["expires_at"].as_i64().is_some_and(|t| t > self.time),
            )?;
            Some(d)
        };
        if self.managed.is_some() {
            return self.managed_login(conn, prior.as_ref()).await;
        }
        let mut use_token = false;
        if r.proof.is_some() {
            let c = self.controller(conn).await?;
            let a = &c.attempt;
            use_token = a.action == "use";
            self.generation(conn).await?;
            let user = if let Some(signed) = &r.account_grant {
                let g: Grant = verify(signed, "grant", &self.signer.public)?;
                let user = uuid(&g.user_guid)?;
                require(
                    g.authority == r.authority
                        && g.attempt_hash == c.digest
                        && g.expires_at > self.time
                        && member(conn, &user, &self.host.peer_guid).await?,
                )?;
                if use_token {
                    require(
                        g.management_id.is_some()
                            && g.management_id == r.management_id
                            && g.source == r.source,
                    )?;
                } else {
                    require(g.management_id.is_none() && g.source.is_none())?;
                }
                if check {
                    consume(conn, &format!("grant:{}", g.nonce), g.expires_at).await?;
                }
                Some(user)
            } else {
                None
            };
            if use_token {
                let id = r.management_id.as_deref().ok_or(PolicyError::Forbidden)?;
                let t = self.token(conn, id).await?;
                require(
                    r.password_epoch.is_none()
                        && t.user_guid == user
                        && t.token_type == a.destination,
                )?;
                if user.is_none() {
                    require(
                        t.client_guid == c.client_guid
                            && t.proof_pk.as_deref() == Some(c.proof_key.as_ref())
                            && r.management_id == a.management_id,
                    )?;
                }
                if !check {
                    sqlx::query("UPDATE remember_token SET last_sync=?,last_used_at=?,expires_at=min(issued_at+?,?)
                        WHERE management_id=?")
                        .bind(self.time).bind(self.time).bind(30*DAY).bind(self.time+7*DAY).bind(id).execute(&mut *conn).await?;
                }
            } else if check {
                self.reserve(conn, &c, user.as_deref()).await?;
            } else {
                let id = r.management_id.as_deref().ok_or(PolicyError::Forbidden)?;
                let row = Stored::load(conn, id, self.host, &r.enrollment_id, self.time).await?;
                require(
                    row.issued_at.is_none()
                        && row.decision_nonce.is_none()
                        && row.user_guid == user
                        && row.attempt_hash == c.digest
                        && row.client_guid == c.client_guid,
                )?;
            }
        } else {
            require(r.account_grant.is_none() && r.management_id.is_none())?;
        }
        if !use_token && r.source.as_deref() == Some("managed") {
            let manual = self.matches_manual_password();
            require(
                manual
                    || (self.host.password_ready
                        && r.password_epoch == Some(self.host.password_epoch)),
            )?;
            if !manual || self.host.password_deadline > self.time {
                self.expires = self.expires.min(self.host.password_deadline);
            }
        }
        if !use_token && r.proof.is_some() {
            sqlx::query(
                "UPDATE remember_token SET decision_nonce=?,expires_at=? WHERE management_id=?",
            )
            .bind((!check).then_some(&self.nonce))
            .bind(self.expires)
            .bind(&self.id)
            .execute(&mut *conn)
            .await?;
        }
        let token = if use_token {
            r.management_id.as_deref()
        } else {
            None
        };
        self.session(conn, prior.as_ref(), true, token).await
    }

    async fn reserve(
        &mut self,
        conn: &mut SqliteConnection,
        c: &Controller,
        user: Option<&[u8]>,
    ) -> Result<()> {
        let r = self.request;
        let a = &c.attempt;
        let pk = if user.is_some() {
            require(r.management_id.is_none())?;
            self.id = Some(Uuid::new_v4().to_string());
            None
        } else {
            uuid(r.management_id.as_deref().ok_or(PolicyError::Forbidden)?)?;
            Some(c.proof_key.as_ref())
        };
        let n = sqlx::query(
            "INSERT OR IGNORE INTO remember_token
             (management_id,token_type,source,enrollment_id,peer_guid,peer_id,client_guid,client_id,user_guid,
              mode,scope,proof_pk,access_generation,reset_generation,personal_generation,attempt_hash,created_at,expires_at,last_sync)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&self.id).bind(&a.destination).bind(&r.source).bind(&r.enrollment_id)
            .bind(&self.host.peer_guid).bind(&r.peer_id).bind(&c.client_guid).bind(&a.client_id)
            .bind(user).bind(&a.mode).bind(&a.scope).bind(pk).bind(r.access_generation)
            .bind(r.reset_generation).bind(r.personal_generation).bind(&c.digest)
            .bind(self.time).bind(self.expires).bind(self.time).execute(conn).await?.rows_affected();
        require(n == 1)
    }

    async fn register(&mut self, conn: &mut SqliteConnection) -> Result<()> {
        let r = self.request;
        let previous = self.previous(&["admit"])?;
        let c = self.controller(conn).await?;
        require(
            c.attempt.destination == "client"
                && previous["management_id"] == json!(r.management_id)
                && previous["expires_at"]
                    .as_i64()
                    .is_some_and(|t| t > self.time),
        )?;
        self.expires = self.expires.min(
            previous["expires_at"]
                .as_i64()
                .ok_or(PolicyError::Forbidden)?,
        );
        let receipt = r.receipt.as_ref().ok_or(PolicyError::Forbidden)?;
        let payload: Receipt = decode(&receipt.decode(16384)?.0)?;
        require(
            previous["nonce"] == payload.decision_nonce
                && previous["password_epoch"] == json!(r.password_epoch)
                && previous["access_generation"] == r.access_generation.unwrap_or_default()
                && previous["reset_generation"] == r.reset_generation
                && previous["personal_generation"] == r.personal_generation,
        )?;
        let id = issue(conn, self.signer, self.host, &c, receipt, None, self.time).await?;
        require(Some(&id) == r.management_id.as_ref())
    }
}
