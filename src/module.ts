import { Module } from '@nestjs/common';
import { Accounts } from './application/accounts';
import { Documents } from './application/documents';
import { WebController } from './http/controller';
import { Cryptography } from './infrastructure/crypto';
import { Database } from './infrastructure/database';
import { Keycloak } from './infrastructure/keycloak';

@Module({
  controllers: [WebController],
  providers: [Accounts, Documents, Database, Cryptography, Keycloak],
})
export class AppModule {}
