-- AlterTable
ALTER TABLE "Repository" ADD COLUMN     "commentOnClean" BOOLEAN,
ADD COLUMN     "statusLabelsEnabled" BOOLEAN NOT NULL DEFAULT false;
