ALTER TABLE grants DROP CONSTRAINT grants_document_fkey;
ALTER TABLE grants ADD CONSTRAINT grants_document_fkey
  FOREIGN KEY (document) REFERENCES documents(id) ON DELETE CASCADE;
