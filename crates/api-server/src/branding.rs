use crate::AuthenticatedUser;
use base64::prelude::{Engine as _, BASE64_STANDARD};
use image::{imageops::FilterType, DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits};
use rocket::{
    data::{Data, ToByteUnit},
    get,
    http::{Header, Status},
    put,
    response::status::Custom,
    routes,
    serde::json::Json,
    Build, Responder, Rocket, State,
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use state::{
    branding::{Branding, DEFAULT_TITLE, MAX_LOGO_BYTES},
    ApiState, AuthenticatedUserInfo,
};
use std::io::Cursor;
use tokio::sync::Semaphore;
use uuid::Uuid;

pub(crate) fn mount(rocket: Rocket<Build>) -> Rocket<Build> {
    rocket.mount("/api", routes![read, update])
}

#[derive(Responder)]
struct Response {
    inner: Custom<Json<Value>>,
    cache_control: Header<'static>,
}

fn response(status: Status, value: Value) -> Response {
    Response {
        inner: Custom(status, Json(value)),
        cache_control: Header::new("Cache-Control", "no-store"),
    }
}

fn error(status: Status, message: &str) -> Response {
    response(status, json!({ "error": message }))
}

fn database_error(err: sqlx::Error) -> Response {
    if matches!(err, sqlx::Error::RowNotFound) {
        return error(Status::NotFound, "Tenant not found.");
    }
    log::trace!("Tenant branding database error: {err}");
    error(
        Status::InternalServerError,
        "Cannot access tenant branding.",
    )
}

fn success(team: Option<Uuid>, branding: Branding) -> Response {
    response(
        Status::Ok,
        json!({
            "tenant_guid": team.map(|id| id.to_string()),
            "web_title": branding.web_title,
            "client_title": branding.client_title,
            "accent_color": branding.accent_color,
            "logo_png": branding.logo_png.map(|bytes| BASE64_STANDARD.encode(bytes)),
        }),
    )
}

fn target(user: &AuthenticatedUserInfo, requested: Option<&str>) -> Result<Option<Uuid>, Response> {
    if !user.is_interactive() || (requested.is_some() && !user.is_system_admin()) {
        return Err(error(Status::Forbidden, "Access denied."));
    }
    match requested {
        Some(id) => Uuid::parse_str(id)
            .map(Some)
            .map_err(|_| error(Status::BadRequest, "Invalid tenant ID.")),
        None => Ok(Uuid::from_slice(&user.team_id).ok()),
    }
}

#[get("/branding?<tenant_guid>")]
async fn read(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    tenant_guid: Option<&str>,
) -> Result<Response, Response> {
    let Some(team) = target(&user.info, tenant_guid)? else {
        return Ok(success(None, Branding::default()));
    };
    let branding = state
        .tenant_branding(team.as_bytes())
        .await
        .map_err(database_error)?;
    Ok(success(Some(team), branding))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    web_title: String,
    client_title: String,
    accent_color: String,
    #[serde(default, deserialize_with = "logo_field")]
    logo_png: Option<Option<String>>,
}

// Serde otherwise maps both a missing field (keep) and JSON null (clear) to None.
fn logo_field<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}

fn title(text: &str) -> Result<&str, Response> {
    if text.chars().any(|c| {
        c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) || text.trim().chars().count() > 64 {
        return Err(error(Status::BadRequest, "Use up to 64 characters without control or direction marks."));
    }
    Ok(match text.trim() {
        "" => DEFAULT_TITLE,
        value => value,
    })
}

#[put("/branding?<tenant_guid>", format = "json", data = "<data>")]
async fn update(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    tenant_guid: Option<&str>,
    data: Data<'_>,
) -> Result<Response, Response> {
    if !user.info.is_admin_or_tenant_admin() {
        return Err(error(
            Status::Forbidden,
            "Only administrators can edit branding.",
        ));
    }
    let team = target(&user.info, tenant_guid)?
        .ok_or_else(|| error(Status::Forbidden, "No tenant assigned."))?;
    let body = data
        .open(1500.kibibytes())
        .into_bytes()
        .await
        .map_err(|_| error(Status::BadRequest, "Cannot read branding data."))?;
    if !body.is_complete() {
        return Err(error(
            Status::PayloadTooLarge,
            "Branding data exceeds 1500 KiB.",
        ));
    }
    let input: Update = serde_json::from_slice(&body)
        .map_err(|_| error(Status::BadRequest, "Invalid branding data."))?;
    let web_title = title(&input.web_title)?;
    let client_title = title(&input.client_title)?;
    let color = input.accent_color;
    if color.len() != 7
        || !color.starts_with('#')
        || !color[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(error(Status::BadRequest, "Use a color in #RRGGBB format."));
    }
    let logo = match input.logo_png {
        Some(Some(data)) => Some(Some(convert_logo(data).await?)),
        Some(None) => Some(None),
        None => None,
    };
    let branding = state
        .save_tenant_branding(
            team.as_bytes(),
            web_title,
            client_title,
            &color.to_ascii_uppercase(),
            logo,
        )
        .await
        .map_err(database_error)?;
    Ok(success(Some(team), branding))
}

async fn convert_logo(data: String) -> Result<Vec<u8>, Response> {
    static DECODERS: Semaphore = Semaphore::const_new(2);
    let permit = DECODERS.try_acquire().map_err(|_| {
        error(
            Status::ServiceUnavailable,
            "Logo processing is busy. Try again.",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        normalize(&data)
    })
    .await
    .map_err(|_| error(Status::InternalServerError, "Logo processing failed."))?
    .ok_or_else(|| {
        error(
            Status::BadRequest,
            "Use a 4:1 PNG or JPEG up to 4096 × 1024 pixels and 1 MiB.",
        )
    })
}

fn normalize(data: &str) -> Option<Vec<u8>> {
    let bytes = BASE64_STANDARD.decode(data).ok()?;
    if bytes.len() > 1024 * 1024 {
        return None;
    }
    let mut reader = ImageReader::new(Cursor::new(&bytes))
        .with_guessed_format()
        .ok()?;
    match reader.format()? {
        ImageFormat::Png if bytes.ends_with(b"\0\0\0\0IEND\xaeB\x60\x82") => (),
        ImageFormat::Jpeg if bytes.ends_with(b"\xff\xd9") => (),
        _ => return None,
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(1024);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    let decoder = reader.into_decoder().ok()?;
    let (width, height) = decoder.dimensions();
    if height == 0 || width != height * 4 {
        return None;
    }
    let image = DynamicImage::from_decoder(decoder).ok()?.into_rgba8();
    let resized = image::imageops::resize(&image, 512, 128, FilterType::Lanczos3);
    let mut output = Cursor::new(Vec::new());
    resized.write_to(&mut output, ImageFormat::Png).ok()?;
    (output.position() <= MAX_LOGO_BYTES as u64).then(|| output.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::local::asynchronous::Client;
    use state::UserPasswordInfo;

    fn encoded(image: DynamicImage, format: ImageFormat) -> String {
        let mut data = Cursor::new(Vec::new());
        image.write_to(&mut data, format).unwrap();
        BASE64_STANDARD.encode(data.into_inner())
    }

    #[test]
    fn accepts_cropped_jpeg_and_rejects_invalid_logos() {
        let jpeg = encoded(DynamicImage::new_rgb8(64, 16), ImageFormat::Jpeg);
        let png = normalize(&jpeg).unwrap();
        assert!(png.len() <= MAX_LOGO_BYTES);
        assert_eq!(image::guess_format(&png).unwrap(), ImageFormat::Png);
        assert!(normalize(&jpeg[..jpeg.len() - 4]).is_none());
        assert!(normalize("%%%").is_none());
        assert!(normalize(&BASE64_STANDARD.encode(vec![0; 1024 * 1024 + 1])).is_none());
        for (width, height) in [(16, 16), (4100, 1025)] {
            assert!(normalize(&encoded(
                DynamicImage::new_luma8(width, height),
                ImageFormat::Png
            ))
            .is_none());
        }
    }

    #[rocket::async_test]
    async fn branding_is_scoped_to_the_session_and_only_admins_can_change_it() {
        let dir = std::env::temp_dir().join(format!("tcdesk-branding-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("db.sqlite3");
        let state = ApiState::new_with_db(&path).await;
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        let other = state
            .create_tenant(&utils::TenantCreateRequest {
                name: "Other".into(),
                email: String::new(),
                note: None,
            })
            .await
            .unwrap();
        let password = bcrypt::hash("test", 4).unwrap();
        let mut headers = Vec::new();
        for (name, role) in [("member", 0), ("system", 1), ("tenant", 2)] {
            sqlx::query(
                "INSERT INTO user (guid, name, password, status, grp, team, role)
                SELECT ?, ?, ?, 1, guid, team, ? FROM grp WHERE team = ? AND name = 'Default'",
            )
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .bind(name)
            .bind(&password)
            .bind(role)
            .bind(&state::DEFAULT_TEAM_GUID_BYTES[..])
            .execute(&pool)
            .await
            .unwrap();
            let (_, token) = state
                .user_login(
                    &name.to_owned(),
                    UserPasswordInfo::from_password("test"),
                    false,
                )
                .await
                .unwrap();
            headers.push(Header::new(
                "Authorization",
                format!("Bearer {}", token.to_base64()),
            ));
        }
        pool.close().await;
        let [member, system, tenant] = headers.as_slice() else {
            unreachable!()
        };
        let client = Client::tracked(mount(rocket::build().manage(state)))
            .await
            .unwrap();
        let own = "/api/branding";
        let remote = format!("{own}?tenant_guid={}", other.guid);
        let mut body = json!({
            "web_title": " Console ", "client_title": "", "accent_color": "#abcdef",
            "logo_png": encoded(DynamicImage::new_rgba8(1024, 256), ImageFormat::Png)
        });
        let put = |url: &str, auth: &Header<'static>, data: &Value| {
            client
                .put(url.to_owned())
                .header(auth.clone())
                .json(data)
                .dispatch()
        };
        let get = |url: &str, auth: &Header<'static>| {
            client.get(url.to_owned()).header(auth.clone()).dispatch()
        };
        assert_eq!(put(own, member, &body).await.status(), Status::Forbidden);
        assert_eq!(
            put(&remote, tenant, &body).await.status(),
            Status::Forbidden
        );
        assert_eq!(get(&remote, member).await.status(), Status::Forbidden);
        let saved = put(own, tenant, &body)
            .await
            .into_json::<Value>()
            .await
            .unwrap();
        assert_eq!(saved["accent_color"], "#ABCDEF");
        assert_eq!(saved["web_title"], "Console");
        assert_eq!(saved["client_title"], "TcDesk");
        let png = BASE64_STANDARD
            .decode(saved["logo_png"].as_str().unwrap())
            .unwrap();
        let image = image::load_from_memory(&png).unwrap().into_rgba8();
        assert_eq!(image.dimensions(), (512, 128));
        assert_eq!(image.get_pixel(0, 0).0[3], 0);
        body["logo_png"] = json!("bogus");
        assert_eq!(put(own, tenant, &body).await.status(), Status::BadRequest);
        let response = get(own, member).await;
        assert_eq!(
            response.headers().get_one("Cache-Control"),
            Some("no-store")
        );
        assert_eq!(response.into_json::<Value>().await.unwrap(), saved);
        body.as_object_mut().unwrap().remove("logo_png");
        body["web_title"] = json!("Revised");
        let revised = put(own, tenant, &body)
            .await
            .into_json::<Value>()
            .await
            .unwrap();
        assert_eq!(revised["logo_png"], saved["logo_png"]);
        assert_eq!(revised["web_title"], "Revised");
        body["web_title"] = json!("Other console");
        let other_brand = put(&remote, system, &body)
            .await
            .into_json::<Value>()
            .await
            .unwrap();
        assert_eq!(other_brand["tenant_guid"], other.guid);
        assert_eq!(other_brand["logo_png"], Value::Null);
        assert_eq!(
            get(own, member).await.into_json::<Value>().await.unwrap(),
            revised
        );
        body["logo_png"] = Value::Null;
        let reset = put(own, tenant, &body)
            .await
            .into_json::<Value>()
            .await
            .unwrap();
        assert_eq!(reset["logo_png"], Value::Null);
        body["web_title"] = json!("text\u{202e}");
        assert_eq!(put(own, tenant, &body).await.status(), Status::BadRequest);
        client
            .rocket()
            .state::<ApiState>()
            .unwrap()
            .close_database()
            .await;
        drop(client);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
