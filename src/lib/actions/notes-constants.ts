export interface FindingNoteAuthor {
  id: string;
  name: string | null;
  email: string | null;
  codename: string | null;
  image: string | null;
}

export interface FindingNoteDto {
  id: string;
  findingId: string;
  authorId: string;
  text: string;
  createdAt: Date;
  updatedAt: Date;
  author: FindingNoteAuthor;
}

export const MAX_NOTE_LENGTH = 1000;
