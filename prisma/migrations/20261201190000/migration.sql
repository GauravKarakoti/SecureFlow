-- AlterTable
ALTER TABLE "Repository" ADD COLUMN     "enabledPresets" TEXT[] DEFAULT ARRAY[]::TEXT[];
