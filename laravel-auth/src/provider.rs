//! Laravel service provider and `ApplicationBuilder` extension for `vaelx-laravel-auth`.

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::cookie::EncryptCookies;
use laravel::foundation::{ApplicationBuilder, ServiceProvider};

use crate::config::VaelAuthConfig;
use crate::guards::{VaelApiKeyGuard, VaelGuard, VaelSessionGuard, VaelUserProvider};
use crate::routes::mount_auth_routes;
use crate::service::VaelAuth;

/// Registers [`VaelAuth`], request guards ([`VaelGuard`], [`VaelSessionGuard`],
/// [`VaelApiKeyGuard`]), optional [`VaelUserProvider`], cookie exemptions, and HTTP
/// auth routes inside a Laravel application.
#[derive(Debug, Clone)]
pub struct VaelAuthServiceProvider {
    config: Option<VaelAuthConfig>,
}

impl VaelAuthServiceProvider {
    /// Creates a provider configured with an explicit [`VaelAuthConfig`].
    #[must_use]
    pub const fn new(config: VaelAuthConfig) -> Self {
        Self {
            config: Some(config),
        }
    }

    /// Creates a provider that loads [`VaelAuthConfig::from_env`] during application config.
    #[must_use]
    pub const fn from_env() -> Self {
        Self { config: None }
    }
}

impl ServiceProvider for VaelAuthServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        match &self.config {
            Some(explicit) => {
                config.set(explicit.clone());
            }
            None => {
                config.set(VaelAuthConfig::from_env(env));
            }
        }
    }

    fn register(&self, app: &mut Registrar) {
        let cfg = app.config().section::<VaelAuthConfig>().clone();

        app.singleton(move |container| {
            let cfg = container.config().section::<VaelAuthConfig>().clone();
            async move { VaelAuth::from_container(&container, &cfg).await }
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelAuth>().await?;
            Ok(VaelGuard::new(laravel::container::Inject::from(auth)))
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelAuth>().await?;
            Ok(VaelSessionGuard::new(laravel::container::Inject::from(
                auth,
            )))
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelAuth>().await?;
            Ok(VaelApiKeyGuard::new(laravel::container::Inject::from(auth)))
        });

        app.singleton(|container| async move {
            let auth = container.resolve::<VaelAuth>().await?;
            Ok(VaelUserProvider::new(laravel::container::Inject::from(
                auth,
            )))
        });

        // Prevent Laravel's `web` EncryptCookies middleware from stripping Vael Auth cookies.
        app.middleware().replace(EncryptCookies::except([
            cfg.session_cookie.clone(),
            cfg.csrf_cookie.clone(),
        ]));

        if cfg.mount_routes {
            app.routing().routes(move |route| {
                mount_auth_routes(route, &cfg);
            });
        }
    }

    async fn boot(&self, app: &laravel::container::Container) -> laravel::Result<()> {
        let _ = app.resolve::<VaelAuth>().await?;
        Ok(())
    }
}

/// Extension trait adding `.with_vael_auth(...)` configuration to [`ApplicationBuilder`].
pub trait VaelAuthExt {
    /// Registers [`VaelAuthServiceProvider`] with an explicit [`VaelAuthConfig`].
    ///
    /// When [`VaelAuthConfig::register_laravel_session_guard`] is `true`, also binds
    /// [`VaelUserProvider`] as Laravel's session guard provider.
    #[must_use]
    fn with_vael_auth(self, config: VaelAuthConfig) -> Self;

    /// Registers [`VaelAuthServiceProvider`] loaded from environment variables.
    #[must_use]
    fn with_vael_auth_from_env(self) -> Self;
}

impl VaelAuthExt for ApplicationBuilder {
    fn with_vael_auth(self, config: VaelAuthConfig) -> Self {
        let register_session_guard = config.register_laravel_session_guard;
        let builder = self.with_providers(move |providers| {
            providers.add(VaelAuthServiceProvider::new(config));
        });
        if register_session_guard {
            builder.with_auth(|auth, _| {
                auth.session::<VaelUserProvider>();
            })
        } else {
            builder
        }
    }

    fn with_vael_auth_from_env(self) -> Self {
        self.with_providers(|providers| {
            providers.add(VaelAuthServiceProvider::from_env());
        })
    }
}
