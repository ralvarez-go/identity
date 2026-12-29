import raw from './generated.json';

export interface GeneratedData {
  modulePath: string;
  goVersion: string;
  latestTag: string;
  archSliceCount: number;
  archSlices: string[];
  cryptoHomes: string[];
  cryptoHomeCount: number;
  cryptoExceptionCount: number;
  adrCount: number;
  guideCount: number;
  diagramCount: number;
  coreMigrationCount: number;
  cliCommandCount: number;
  authAdapterCount: number;
  generatedFrom: {
    module: string;
    tag: string;
    go: string;
  };
}

export const data = raw as GeneratedData;
