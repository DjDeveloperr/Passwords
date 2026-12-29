use super::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

#[derive(Default)]
pub(super) struct ListCache {
    current: RefCell<Option<Filtered>>,
    version: Cell<u64>,
}

struct Filtered {
    revision: u64,
    query: String,
    category: Category,
    sort: SortMode,
    items: Rc<[SelectedItem]>,
}

impl PasswordsApp {
    pub fn visible_items(&self) -> Rc<[SelectedItem]> {
        let query = self.search.text.trim();
        let mut current = self.list_cache.current.borrow_mut();
        if let Some(c) = current.as_ref()
            && c.revision == self.vault_revision
            && c.query == query
            && c.category == self.category
            && c.sort == self.prefs.sort
        {
            return c.items.clone();
        }
        let items: Rc<[_]> = self.filter_items().into();
        *current = Some(Filtered {
            revision: self.vault_revision,
            query: query.into(),
            category: self.category.clone(),
            sort: self.prefs.sort,
            items: items.clone(),
        });
        let version = &self.list_cache.version;
        version.set(version.get().wrapping_add(1));
        items
    }

    pub fn list_version(&self) -> (u64, u64) {
        (self.vault_revision, self.list_cache.version.get())
    }

    pub fn on_visible_rows(&mut self, range: Range<usize>) -> bool {
        self.visible_rows = range;
        self.request_visible_icons();
        false
    }

    pub(super) fn request_visible_icons(&mut self) {
        if self.screen != Screen::Vault || !self.activity.is_visible() || !self.prefs.show_favicons
        {
            return;
        }
        let items = self.visible_items();
        let end = self.visible_rows.end.min(items.len());
        let visible = &items[self.visible_rows.start.min(end)..end];
        let vault = &self.vault;
        let hosts = self
            .selected
            .iter()
            .chain(visible)
            .filter_map(|item| match *item {
                SelectedItem::Credential(i) => {
                    vault.credentials.get(i).map(CredentialItem::clean_host)
                }
                SelectedItem::Passkey(i) => vault.passkeys.get(i).map(|p| p.rp_id.as_str()),
                SelectedItem::Wifi(_) => None,
            });
        self.favicons
            .prefetch(hosts, !rune::is_headless() && !cfg!(test));
    }

    /// Returns ordered indices matching the active category + search query.
    fn filter_items(&self) -> Vec<SelectedItem> {
        let q = self.search.text.trim().to_lowercase();
        match &self.category {
            Category::Passkeys => {
                let mut idx: Vec<usize> = self
                    .vault
                    .passkeys
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| {
                        q.is_empty()
                            || p.rp_id.to_lowercase().contains(&q)
                            || p.user_name.to_lowercase().contains(&q)
                            || p.display_name.to_lowercase().contains(&q)
                    })
                    .map(|(i, _)| i)
                    .collect();
                let records = &self.vault.passkeys;
                match self.prefs.sort {
                    SortMode::Alphabetical => idx.sort_by_cached_key(|&i| {
                        let p = &records[i];
                        (p.rp_id.to_lowercase(), p.user_name.as_str())
                    }),
                    SortMode::RecentlyUsed | SortMode::Modified => {
                        idx.sort_by(|&a, &b| records[b].mdat.total_cmp(&records[a].mdat));
                    }
                }
                idx.into_iter().map(SelectedItem::Passkey).collect()
            }
            Category::Wifi => {
                let mut idx: Vec<usize> = self
                    .vault
                    .wifi
                    .iter()
                    .enumerate()
                    .filter(|(_, w)| {
                        q.is_empty()
                            || w.display_name().to_lowercase().contains(&q)
                            || w.notes.to_lowercase().contains(&q)
                    })
                    .map(|(i, _)| i)
                    .collect();
                let records = &self.vault.wifi;
                match self.prefs.sort {
                    SortMode::Alphabetical => idx.sort_by_cached_key(|&i| {
                        let p = &records[i];
                        p.display_name().to_lowercase()
                    }),
                    SortMode::RecentlyUsed | SortMode::Modified => {
                        idx.sort_by(|&a, &b| records[b].mdat.total_cmp(&records[a].mdat));
                    }
                }
                idx.into_iter().map(SelectedItem::Wifi).collect()
            }
            Category::All | Category::Codes | Category::Security | Category::Group(_) => {
                let mut idx: Vec<usize> = self
                    .vault
                    .credentials
                    .iter()
                    .enumerate()
                    .filter(|(i, c)| {
                        let cat_ok = match &self.category {
                            Category::All => true,
                            Category::Codes => c.has_totp,
                            Category::Security => self
                                .security
                                .by_index
                                .get(*i)
                                .is_some_and(|f| f.has_issue()),
                            Category::Group(g) => c.group.trim() == g.as_str(),
                            _ => false,
                        };
                        if !cat_ok {
                            return false;
                        }
                        if q.is_empty() {
                            return true;
                        }
                        c.title.to_lowercase().contains(&q)
                            || c.domain.to_lowercase().contains(&q)
                            || c.username.to_lowercase().contains(&q)
                            || c.notes.to_lowercase().contains(&q)
                            || c.group.to_lowercase().contains(&q)
                    })
                    .map(|(i, _)| i)
                    .collect();

                let records = &self.vault.credentials;
                match self.prefs.sort {
                    SortMode::Alphabetical => idx.sort_by_cached_key(|&i| {
                        let c = &records[i];
                        (c.display_title().to_lowercase(), c.username.to_lowercase())
                    }),
                    order => {
                        let timestamp = |c: &CredentialItem| {
                            if order == SortMode::RecentlyUsed {
                                c.recency()
                            } else {
                                c.mdat
                            }
                        };
                        idx.sort_by(|&a, &b| {
                            timestamp(&records[b])
                                .total_cmp(&timestamp(&records[a]))
                                .then_with(|| {
                                    records[a].display_title().cmp(&records[b].display_title())
                                })
                        });
                    }
                }

                idx.into_iter().map(SelectedItem::Credential).collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    fn sample() -> PasswordsApp {
        PasswordsApp::new(
            true,
            SavedPrefs {
                show_favicons: false,
                ..Default::default()
            },
            false,
        )
    }

    #[test]
    fn cache_tracks_query_category_sort_and_vault_but_ignores_clock_and_selection() {
        let mut app = sample();
        let all = app.visible_items();
        app.now_unix += 1.;
        app.step_selection(1);
        assert!(Rc::ptr_eq(&all, &app.visible_items()));
        app.search = TextEdit::new("  GITHUB ");
        let github = app.visible_items();
        assert!(!github.is_empty() && github.len() < all.len());
        assert!(Rc::ptr_eq(&github, &app.visible_items()));
        app.prefs.sort = SortMode::Modified;
        let by_date = app.visible_items();
        assert!(!Rc::ptr_eq(&github, &by_date));
        app.select_category(Category::Wifi);
        assert!(app.visible_items().is_empty());
        app.select_category(Category::All);
        let before = app.visible_items();
        app.vault.credentials.push(CredentialItem {
            domain: "github.com".into(),
            ..Default::default()
        });
        app.recompute_vault_stats();
        assert_eq!(app.visible_items().len(), before.len() + 1);
        app.clear_vault();
        assert!(app.visible_items().is_empty());
    }

    #[test]
    fn rune_mounts_only_a_window_of_a_large_vault() {
        let mut app = sample();
        app.vault.credentials = (0..2000)
            .map(|i| CredentialItem {
                domain: format!("example{i:04}.org"),
                ..Default::default()
            })
            .collect();
        app.recompute_vault_stats();
        app.selected = Some(SelectedItem::Credential(0));
        let mut rt = Runtime::new(app, crate::ui::view, (1180., 740.), Env::new(false, 1.));
        rt.frame(0.);
        let mounted = rt
            .elements()
            .iter()
            .filter(|e| e.key.as_deref().is_some_and(|k| k.starts_with("row-cred-")))
            .count();
        assert!((1..100).contains(&mounted), "mounted {mounted} rows");
        assert!(!rt.state.visible_rows.is_empty());
        assert!(rt.find("row-cred-1999").is_none());
        rt.state.step_selection(1999);
        rt.invalidate();
        rt.frame(0.1);
        rt.frame(0.2);
        assert!(rt.find("row-cred-1999").is_some());
    }
}
