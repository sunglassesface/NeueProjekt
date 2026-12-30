PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS german_vocabulary (
  id TEXT PRIMARY KEY,
  lemma TEXT NOT NULL,
  normalized_lemma TEXT NOT NULL UNIQUE,
  translation_fa TEXT NOT NULL DEFAULT '',
  part_of_speech TEXT NOT NULL DEFAULT 'other',
  gender TEXT,
  article TEXT,
  plural TEXT,
  conjugations_json TEXT NOT NULL DEFAULT '{}',
  adjective_declensions_json TEXT NOT NULL DEFAULT '{}',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS german_vocabulary_forms (
  normalized_form TEXT PRIMARY KEY,
  form TEXT NOT NULL,
  translation_fa TEXT NOT NULL DEFAULT '',
  vocabulary_id TEXT NOT NULL,
  form_kind TEXT NOT NULL DEFAULT 'inflection',
  tense TEXT,
  grammatical_person TEXT,
  grammar_case TEXT,
  article_type TEXT,
  FOREIGN KEY (vocabulary_id) REFERENCES german_vocabulary(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS german_vocabulary_forms_word_idx
  ON german_vocabulary_forms(vocabulary_id);

CREATE TABLE IF NOT EXISTS german_vocabulary_sources (
  id TEXT PRIMARY KEY,
  source_key TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT 'lesson',
  metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS german_vocabulary_source_links (
  vocabulary_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  section_ref TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(vocabulary_id, source_id, section_ref),
  FOREIGN KEY (vocabulary_id) REFERENCES german_vocabulary(id) ON DELETE CASCADE,
  FOREIGN KEY (source_id) REFERENCES german_vocabulary_sources(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS german_vocabulary_examples (
  id TEXT PRIMARY KEY,
  vocabulary_id TEXT NOT NULL,
  source_id TEXT,
  german_text TEXT NOT NULL,
  translation_fa TEXT NOT NULL DEFAULT '',
  section_ref TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY (vocabulary_id) REFERENCES german_vocabulary(id) ON DELETE CASCADE,
  FOREIGN KEY (source_id) REFERENCES german_vocabulary_sources(id) ON DELETE SET NULL,
  UNIQUE(vocabulary_id, source_id, german_text, section_ref)
);

CREATE INDEX IF NOT EXISTS german_vocabulary_examples_word_idx
  ON german_vocabulary_examples(vocabulary_id);

CREATE TABLE IF NOT EXISTS user_vocabulary_progress (
  user_id INTEGER NOT NULL,
  vocabulary_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','learning','learned')),
  correct_count INTEGER NOT NULL DEFAULT 0,
  wrong_count INTEGER NOT NULL DEFAULT 0,
  last_seen_at TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(user_id, vocabulary_id),
  FOREIGN KEY(user_id) REFERENCES app_users(id) ON DELETE CASCADE,
  FOREIGN KEY(vocabulary_id) REFERENCES german_vocabulary(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS user_vocabulary_progress_status_idx
  ON user_vocabulary_progress(user_id, status);
